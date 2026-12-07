#!/usr/bin/env python3
"""Regression test for #4183: the steady-sensor freshness check stays wired.

The check only watches sensors whose traffic is steady (beelzebub is sparse by
design and is excluded), reads ES without writing, and is installed by a timer
that runs every 10 minutes and fails the unit on a silent sensor.
"""

import importlib.util
import pathlib

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"


def _load():
    spec = importlib.util.spec_from_file_location(
        "sensor_freshness_watch", SCRIPTS / "sensor-freshness-watch.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_steady_list_excludes_sparse_beelzebub_and_is_nonempty():
    watch = _load()
    assert "beelzebub" not in watch.STEADY_SENSORS
    assert "cowrie" in watch.STEADY_SENSORS and "hellpot" in watch.STEADY_SENSORS
    assert watch.MAX_SILENCE_MIN == 120


def test_unit_and_timer_are_wired():
    service = (SCRIPTS / "sensor-freshness-watch.service").read_text()
    timer = (SCRIPTS / "sensor-freshness-watch.timer").read_text()
    assert (
        "sensor-freshness-watch.py" in (SCRIPTS / "install-sensor-freshness-watch.sh").read_text()
    )
    assert "/usr/local/libexec/apiary-sensor-freshness-watch.py" in service
    assert "OnUnitActiveSec=10min" in timer
