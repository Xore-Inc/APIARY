#!/usr/bin/env python3
"""Create explicit, validated Siemens identities from Conpot's TOML templates.

Ported for conpot v1.0.0 (#4119): mushorg/conpot#637 + #646 moved every
template from XML to TOML and renamed the install root from
/usr/lib/python3.12 (T-Pot's base) to /usr/local/lib/python3.15
(this repo's own python:3.15-slim base, installed via `uv pip install .`).

Two things the TOML migration dropped or never carried over, confirmed by
diffing the shipped default.toml set against the old XML templates this repo
patched before (#4119 evidence):

- The default template's s7comm.toml wires `hardware_identification`,
  `firmware_identification` and `location` to the literal string "empty"
  instead of to the s7_hardware/s7_firmware/s7_location databus keys the old
  s7comm.xml used -- so a Siemens identification read always came back
  blank. Re-wired below, the same way the XML-era patch did it.
- T-Pot's own templates (not a Conpot default -- confirmed against the
  vanilla upstream default.toml, which ships 5020/10201/16100/8800/2121/
  6230/6969) always ran the multi-protocol personas on the standard
  privileged ports this stack's compose/stack files publish externally.
  Rewritten per-protocol below for s7_200/s7_1200/s7_1500; IEC104,
  guardian_ast and kamstrup_382 already match (2404/10001/1025/50100,
  confirmed unchanged between the XML and TOML templates) and need no port
  edit.

databus.py's TOML loader (_initialize_from_toml) takes a bare scalar
as-is and only `eval()`s a `{ value = "..." }` table -- so every value this
patch writes is a bare TOML literal, never a `{ value = ... }` wrapper: no
eval, no quoting-inside-quoting pitfall.
"""

import re
import shutil
import tomllib
from pathlib import Path

ROOT = Path("/usr/local/lib/python3.15/site-packages/conpot/templates")
BASE = ROOT / "default"

# T-Pot's privileged-port convention (verified live against the deployed
# dtagdevsec/conpot:24.04.1 image's shipped XML templates). Only listed where
# it differs from the TOML default; bacnet (47808) and enip (44818) already
# match and are omitted.
PRIVILEGED_PORTS = {
    "modbus.toml": 502,
    "s7comm.toml": 102,
    "snmp.toml": 161,
    "http.toml": 80,
    "ftp.toml": 21,
    "ipmi.toml": 623,
    "tftp.toml": 69,
}

PERSONAS = {
    "s7_200": {
        "unit": "S7-200",
        "description": "Siemens S7-226 compact controller",
        "FacilityName": "Rheinwerk Municipal Water",
        "SystemName": "Raw Water Intake",
        "SystemDescription": "PLC-INTAKE-01",
        "sysContact": "OT Operations",
        "sysLocation": "Intake Station / Cabinet A",
        "sysObjectID": "1.3.6.1.4.1.4196.1.1",
        "s7_id": "S C-RW2A22602019",
        "s7_module_type": "CPU 226 CN REL 02.01",
        "s7_firmware": "V02.01",
        "s7_hardware": "6ES7 216-2BD23-0XB8",
        "s7_location": "Intake Station / Cabinet A",
    },
    "s7_1200": {
        "unit": "S7-1200",
        "description": "Siemens SIMATIC S7-1215C compact controller",
        "FacilityName": "Rheinwerk Municipal Water",
        "SystemName": "Filter Hall 2",
        "SystemDescription": "PLC-FILTER-02",
        "sysContact": "Water Treatment OT",
        "sysLocation": "Treatment Plant / Filter Hall 2",
        "sysObjectID": "1.3.6.1.4.1.4196.1.2",
        "s7_id": "S C-RW4B12152024",
        "s7_module_type": "CPU 1215C DC/DC/DC",
        "s7_firmware": "V04.05.01",
        "s7_hardware": "6ES7 215-1AG40-0XB0",
        "s7_location": "Treatment Plant / Filter Hall 2",
    },
    "s7_1500": {
        "unit": "S7-1500",
        "description": "Siemens SIMATIC S7-1516 process controller",
        "FacilityName": "NordChem Process Industries",
        "SystemName": "Reactor Line 4",
        "SystemDescription": "PLC-REACTOR-04",
        "sysContact": "Process Control Engineering",
        "sysLocation": "Building P4 / Control Cabinet 4A",
        "sysObjectID": "1.3.6.1.4.1.4196.1.3",
        "s7_id": "S C-NC7F15162025",
        "s7_module_type": "CPU 1516-3 PN/DP",
        "s7_firmware": "V02.09.04",
        "s7_hardware": "6ES7 516-3AN02-0AB0",
        "s7_location": "Building P4 / Control Cabinet 4A",
    },
}


def toml_literal(value):
    if isinstance(value, str):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    if isinstance(value, bool):
        return "true" if value else "false"
    return repr(value)


def set_scalar(text, key, value, *, path_for_errors):
    """Replace the single `key = ...` line with a bare TOML literal."""
    pattern = re.compile(rf"^{re.escape(key)} = .*$", re.MULTILINE)
    matches = pattern.findall(text)
    if len(matches) != 1:
        raise SystemExit(
            f"persona_patch: expected exactly one `{key} = ...` line in "
            f"{path_for_errors}, found {len(matches)}"
        )
    return pattern.sub(toml_literal(value).join([f"{key} = ", ""]), text, count=1)


def replace_exact(text, old, new, path_for_errors, label):
    if text.count(old) != 1:
        raise SystemExit(
            f"persona_patch: expected exactly one occurrence of {label} in "
            f"{path_for_errors}, refusing to patch blind"
        )
    return text.replace(old, new, 1)


def rewrite_port(path):
    port = PRIVILEGED_PORTS.get(path.name)
    if port is None:
        return
    text = path.read_text()
    text = set_scalar(text, "port", port, path_for_errors=path)
    path.write_text(text)
    tomllib.loads(path.read_text())  # fail loudly on malformed TOML


def build_persona(name, values):
    target = ROOT / name
    shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(BASE, target)

    template_path = target / "template.toml"
    text = template_path.read_text()
    text = set_scalar(text, "unit", values["unit"], path_for_errors=template_path)
    text = set_scalar(text, "description", values["description"], path_for_errors=template_path)
    text = set_scalar(text, "FacilityName", values["FacilityName"], path_for_errors=template_path)
    text = set_scalar(text, "SystemName", values["SystemName"], path_for_errors=template_path)
    # SystemDescription/sysContact/sysLocation/sysObjectID: the default
    # template's own SNMP identity keys (sysDescr/sysContact/sysLocation/
    # sysObjectID in snmp.toml's symbol table map straight to these) --
    # without overriding them every s7_* persona answered SNMP with the
    # same generic "Mouser Factory"/"Venus" identity regardless of which
    # persona was selected (confirmed live with snmpget against an
    # unpatched build, #4119).
    text = set_scalar(
        text, "SystemDescription", values["SystemDescription"], path_for_errors=template_path
    )
    text = set_scalar(text, "sysContact", values["sysContact"], path_for_errors=template_path)
    text = set_scalar(text, "sysLocation", values["sysLocation"], path_for_errors=template_path)
    text = set_scalar(text, "sysObjectID", values["sysObjectID"], path_for_errors=template_path)
    text = set_scalar(text, "s7_id", values["s7_id"], path_for_errors=template_path)
    text = set_scalar(
        text, "s7_module_type", values["s7_module_type"], path_for_errors=template_path
    )
    # s7_firmware/s7_hardware/s7_location do not exist in the default
    # databus yet -- added here, then wired from s7comm.toml below.
    anchor = 'empty = ""\n'
    if text.count(anchor) != 1:
        raise SystemExit(
            f"persona_patch: expected exactly one `{anchor.strip()}` line in {template_path}"
        )
    addition = (
        f'empty = ""\n'
        f"s7_firmware = {toml_literal(values['s7_firmware'])}\n"
        f"s7_hardware = {toml_literal(values['s7_hardware'])}\n"
        f"s7_location = {toml_literal(values['s7_location'])}\n"
    )
    text = text.replace(anchor, addition, 1)
    template_path.write_text(text)
    tomllib.loads(template_path.read_text())

    s7_path = target / "s7comm.toml"
    text = s7_path.read_text()
    text = replace_exact(
        text,
        '{ id = "W#16#0006", name = "hardware_identification", value = "empty" },',
        '{ id = "W#16#0006", name = "hardware_identification", value = "s7_hardware" },',
        s7_path,
        "the hardware_identification status-list item",
    )
    text = replace_exact(
        text,
        '{ id = "W#16#0006", name = "firmware_identification", value = "empty" },',
        '{ id = "W#16#0006", name = "firmware_identification", value = "s7_firmware" },',
        s7_path,
        "the firmware_identification status-list item",
    )
    text = replace_exact(
        text,
        '{ id = "W#16#000B", name = "location", value = "empty" },',
        '{ id = "W#16#000B", name = "location", value = "s7_location" },',
        s7_path,
        "the location status-list item",
    )
    s7_path.write_text(text)
    tomllib.loads(s7_path.read_text())

    for proto_file in target.glob("*.toml"):
        rewrite_port(proto_file)

    # set_scalar already enforced exactly one assignment per key; parse once
    # more to catch any TOML damage the port rewrite could have introduced.
    tomllib.loads(template_path.read_text())
    for required in (
        values["FacilityName"],
        values["SystemName"],
        values["s7_id"],
        values["s7_firmware"],
    ):
        if required not in template_path.read_text():
            raise SystemExit(f"persona {name} failed validation: missing {required}")


for _name, _values in PERSONAS.items():
    build_persona(_name, _values)


def patch_existing(name, template_entities, values):
    """Patch a shipped non-S7 template's template.toml in place."""
    path = ROOT / name / "template.toml"
    text = path.read_text()
    for key, value in template_entities.items():
        text = set_scalar(text, key, value, path_for_errors=path)
    for key, value in values.items():
        text = set_scalar(text, key, value, path_for_errors=path)
    path.write_text(text)
    tomllib.loads(path.read_text())


patch_existing(
    "IEC104",
    {"unit": "Substation RTU", "description": "ElbeGrid 110/20 kV substation IEC 60870-5-104 RTU"},
    {
        "FacilityName": "ElbeGrid Distribution",
        "SystemName": "RTU-SUB17-A",
        "SystemDescription": "SICAM A8000 / CP-8050",
        "sysContact": "Grid Control Centre",
        "sysName": "rtu-sub17-a",
        "sysLocation": "Substation 17 / Relay Room",
        "CommonAddress": "0x0117",
    },
)

patch_existing(
    "guardian_ast",
    {
        "unit": "Guardian AST tank monitor",
        "description": "NorthFuel station 042 automatic tank gauge",
    },
    {
        "station_name": "NORTHFUEL STATION 042",
        "product1": "DIESEL",
        "product2": "E10",
        "product3": "SUPER PLUS",
        "product4": "ADBLUE",
        # guardian_ast_server.py passes these straight into
        # random.randint(vol, vol + 200), which raises ValueError on
        # anything but an int -- a float here crashes every connection
        # handler. temp1-4 are only ever formatted as strings, so they stay
        # floats.
        "vol1": 18472,
        "vol2": 12631,
        "vol3": 8842,
        "vol4": 3270,
        "temp1": 13.8,
        "temp2": 14.1,
        "temp3": 13.6,
        "temp4": 14.0,
    },
)

patch_existing(
    "kamstrup_382",
    {"unit": "MULTICAL 382", "description": "Stadtwaerme West loop billing heat meter"},
    {
        "register_13": 38204217,
        "register_51": 1874263,
        "register_54": 24072100,
        "register_55": 24062100,
        "software_version": "6.2 (E7)",
        "device_name": "HEATMETER-WEST-0382",
        "mac_address": "00:13:EA:42:03:82",
        "use_dhcp": "NO",
        "ip_addr": "10.42.38.82",
        "ip_gateway": "10.42.38.1",
        "ip_subnet": "255.255.255.0",
        "kap_a_server_hostname": "meter-gw-01.stadtwaerme.local",
        "kap_a_server_ip": "10.42.38.10",
    },
)

print(
    "persona_patch: built s7_200/s7_1200/s7_1500 from default.toml, re-wired s7comm identity, patched IEC104/guardian_ast/kamstrup_382, rewrote ports"
)
