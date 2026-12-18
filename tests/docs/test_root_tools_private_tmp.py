#!/usr/bin/env python3
"""#4462: root host tools do not write predictable names into the shared /tmp."""

import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_registry_baseline_regeneration_writes_its_domain_xml_to_a_private_file():
    text = (ROOT / "sandbox/windows/orchestrate/run_sample.py").read_text()
    assert "/tmp/{edit_domain}.xml" not in text
    assert "tempfile.mkstemp(" in text


def test_netgw_capture_directory_is_not_a_fixed_tmp_name():
    text = (ROOT / "sandbox/netgw/netgw.py").read_text()
    assert 'Path("/tmp") / f"sbx-capture-' not in text
    assert "tempfile.mkdtemp(" in text
