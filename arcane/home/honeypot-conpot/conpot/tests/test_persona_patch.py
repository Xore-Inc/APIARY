#!/usr/bin/env python3
"""Test conpot/persona_patch.py (#4119, TOML port) against a fixture tree
shaped like the real conpot v1.0.0 templates directory."""

import tempfile
import tomllib
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent.parent / "persona_patch.py"

DEFAULT_TEMPLATE_TOML = """[core.template]
unit = "multi-protocol sample"
vendor = "Conpot"
description = "Sample profile enabling most Conpot protocols (Siemens-flavored identity strings for deception)"
protocols = ["modbus", "s7comm"]
creator = "the conpot team"

[core.databus.key_value_mappings]
FacilityName = "Mouser Factory"
SystemName = "Technodrome"
SystemDescription = "Siemens, SIMATIC, S7-200"
sysObjectID = "0.0"
sysContact = "Siemens AG"
sysLocation = "Venus"
Copyright = "Original Siemens Equipment"
s7_id = "88111222"
s7_module_type = "IM151-8 PN/DP CPU"
empty = ""
s7_db1 = { value = "bytearray(256)" }
"""

DEFAULT_S7COMM_TOML = """[s7comm]
enabled = true
host = "0.0.0.0"
port = 10201

[[s7comm.system_status_lists]]
id = "W#16#xy11"
name = "Module Identification"
items = [
  { id = "W#16#0001", name = "module_identification", value = "empty" },
  { id = "W#16#0006", name = "hardware_identification", value = "empty" },
  { id = "W#16#0006", name = "firmware_identification", value = "empty" },
]

[[s7comm.system_status_lists]]
id = "W#16#xy1C"
name = "Component Identification"
items = [
  { id = "W#16#000B", name = "location", value = "empty" },
]
"""

DEFAULT_MODBUS_TOML = "[modbus]\nenabled = true\nport = 5020\n"

IEC104_TEMPLATE_TOML = """[core.template]
unit = "S7-300"
vendor = "Siemens"
description = "Creates a simple device for IEC 60870-5-104"

[core.databus.key_value_mappings]
FacilityName = "Compagnie Generale des Eaux"
SystemName = "CP 343-1 IT"
SystemDescription = "Siemens, SIMATIC, S7-300"
sysContact = ""
sysName = ""
sysLocation = ""
CommonAddress = "0x1e28"
"""


def _build_fixture_root(tmp: Path) -> Path:
    root = tmp / "templates"
    default = root / "default"
    default.mkdir(parents=True)
    (default / "template.toml").write_text(DEFAULT_TEMPLATE_TOML)
    (default / "s7comm.toml").write_text(DEFAULT_S7COMM_TOML)
    (default / "modbus.toml").write_text(DEFAULT_MODBUS_TOML)
    iec = root / "IEC104"
    iec.mkdir()
    (iec / "template.toml").write_text(IEC104_TEMPLATE_TOML)
    return root


def _run_module(root: Path):
    src = MODULE_PATH.read_text()
    src = src.replace(
        'ROOT = Path("/usr/local/lib/python3.15/site-packages/conpot/templates")',
        f"ROOT = Path({str(root)!r})",
    )
    # Only exercise the S7 persona build + port rewrite in this fixture (no
    # guardian_ast/kamstrup_382 fixtures here); drop the patch_existing()
    # calls for templates this fixture doesn't have.
    marker = 'patch_existing(\n    "IEC104",'
    assert src.count(marker) == 1
    head, tail = src.split(marker, 1)
    src = head + marker + tail.split(")\n\n", 1)[0] + ")\n"
    ns: dict = {}
    exec(compile(src, str(MODULE_PATH), "exec"), ns)
    return ns


class PersonaPatchTest(unittest.TestCase):
    def test_builds_persona_and_rewires_s7_identity(self):
        with tempfile.TemporaryDirectory() as d:
            root = _build_fixture_root(Path(d))
            _run_module(root)

            for name in ("s7_200", "s7_1200", "s7_1500"):
                t = tomllib.loads((root / name / "template.toml").read_text())
                mappings = t["core"]["databus"]["key_value_mappings"]
                self.assertIn("s7_firmware", mappings)
                self.assertIn("s7_hardware", mappings)
                self.assertIn("s7_location", mappings)

                s7comm_text = (root / name / "s7comm.toml").read_text()
                self.assertIn(
                    'name = "hardware_identification", value = "s7_hardware"', s7comm_text
                )
                self.assertIn(
                    'name = "firmware_identification", value = "s7_firmware"', s7comm_text
                )
                self.assertIn('name = "location", value = "s7_location"', s7comm_text)
                # ports rewritten to the privileged convention
                self.assertEqual(tomllib.loads(s7comm_text)["s7comm"]["port"], 102)
                self.assertEqual(
                    tomllib.loads((root / name / "modbus.toml").read_text())["modbus"]["port"],
                    502,
                )

            s7_1200 = tomllib.loads((root / "s7_1200" / "template.toml").read_text())
            m = s7_1200["core"]["databus"]["key_value_mappings"]
            self.assertEqual(m["SystemName"], "Filter Hall 2")
            self.assertEqual(m["s7_id"], "S C-RW4B12152024")

    def test_patches_iec104_identity(self):
        with tempfile.TemporaryDirectory() as d:
            root = _build_fixture_root(Path(d))
            _run_module(root)
            t = tomllib.loads((root / "IEC104" / "template.toml").read_text())
            m = t["core"]["databus"]["key_value_mappings"]
            self.assertEqual(m["FacilityName"], "ElbeGrid Distribution")
            self.assertEqual(m["CommonAddress"], "0x0117")


if __name__ == "__main__":
    unittest.main()
