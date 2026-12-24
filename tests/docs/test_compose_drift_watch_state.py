"""The timer's compose drift watch remembers failing streaks between runs.

Its default state directory belongs to the deployment runner's account, so
the run under systemd could not write it and the one-hour threshold never
filled up.
"""

import re
from pathlib import Path

ALARMS = Path(__file__).resolve().parents[2] / "ops/alarms"


def test_the_state_file_is_in_the_unit_s_own_directory():
    unit = (ALARMS / "units/apiary-watch@.service").read_text()
    name = re.search(r"^StateDirectory=(\S+)$", unit, re.M).group(1)
    wrapper = (ALARMS / "apiary-watch").read_text()
    assert f"FAILING_STREAK_STATE_FILE=${{STATE_DIRECTORY:-/var/lib/{name}}}/" in wrapper
