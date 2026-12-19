"""#4320: the Edge policies of the Windows sandbox images live in two places, the
.reg that patch-golden.sh merges into an existing image and the table in
05-offline-software.ps1 that a fresh build sets. They must stay the same list."""

import pathlib
import re

PACKER = pathlib.Path(__file__).resolve().parents[2] / "sandbox" / "windows" / "packer"


def _reg():
    text = (PACKER / "edge-policies.reg").read_text(encoding="utf-8")
    values = {}
    for name, value in re.findall(r'^"(\w+)"=(dword:[0-9a-f]{8}|"[^"]*")\s*$', text, re.M):
        values[name] = (
            int(value[6:], 16) if value.startswith("dword:") else value[1:-1].replace("\\\\", "\\")
        )
    return values


def _ps1():
    text = (PACKER / "scripts" / "05-offline-software.ps1").read_text(encoding="utf-8")
    block = re.search(r"\$edgePolicies = \[ordered\]@\{(.*?)\n\}", text, re.S).group(1)
    values = {name: int(v) for name, v in re.findall(r"(\w+) = (\d+)", block)}
    string = re.search(r"Set-ItemProperty \$edge DownloadDirectory '([^']*)' -Type String", text)
    values["DownloadDirectory"] = string.group(1)
    return values


def test_the_reg_and_the_build_script_set_the_same_policies():
    assert _reg() == _ps1()


def test_the_download_policies_a_url_run_needs_are_present():
    values = _reg()
    assert values["HideFirstRunExperience"] == 1
    assert values["PromptForDownloadLocation"] == 0
    assert values["DownloadRestrictions"] == 0
    assert values["SmartScreenEnabled"] == 0
    assert values["DownloadDirectory"].endswith("\\Downloads")


def test_patch_golden_merges_the_reg():
    assert "edge-policies.reg" in (PACKER / "patch-golden.sh").read_text(encoding="utf-8")


def test_the_unsupported_flag_warning_is_off():
    # #4862: URL runs start Edge with --log-net-log; its warning infobar is a tell.
    assert _reg()["CommandLineFlagSecurityWarningsEnabled"] == 0
    orchestrator = PACKER.parent / "orchestrate" / "guest-orchestrator.ps1"
    assert "CommandLineFlagSecurityWarningsEnabled -Value 0" in orchestrator.read_text(
        encoding="utf-8"
    )
