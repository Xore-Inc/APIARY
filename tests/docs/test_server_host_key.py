"""The jobs that sign in to the server connect only to the host key they were given."""

import re
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"


def test_every_connection_checks_the_host_key():
    checked = 0
    for path in WORKFLOWS.glob("*.yml"):
        text = path.read_text(encoding="utf-8")
        for mode in re.findall(r"StrictHostKeyChecking=([a-z-]+)", text):
            assert mode == "yes", path.name
            checked += 1
        if "StrictHostKeyChecking" in text:
            assert text.count("secrets.VPS_SSH_KEY") == text.count("secrets.VPS_KNOWN_HOSTS"), (
                path.name
            )
    assert checked
