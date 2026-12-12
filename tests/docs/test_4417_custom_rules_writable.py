"""#4417/#4339: the drain unit runs under ProtectSystem=strict, so the directory the
YARA gate writes to must be in its ReadWritePaths, and the installer must create it."""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
UNIT = (ROOT / "analysis/ghidra/worker/honeypot-gpu-queue-drain.service").read_text()
INSTALLER = (ROOT / "analysis/ghidra/install-analysis-host.sh").read_text()


def test_drain_unit_can_write_custom_yara():
    assert "ProtectSystem=strict" in UNIT
    paths = re.search(r"^ReadWritePaths=(.*)$", UNIT, re.M).group(1).split()
    assert "-/var/lib/apiary/rules/custom" in paths


def test_installer_creates_both_custom_dirs():
    assert "install -d -m 0755 -o root -g root /var/lib/apiary/rules/custom\n" in INSTALLER
    assert "/var/lib/apiary/rules/custom-sigma" in INSTALLER
