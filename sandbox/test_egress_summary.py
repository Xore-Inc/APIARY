"""Tests for egress-summary.py (#4047): the interface of every captured packet
comes from its SLL2 header, and anything not on the bridge or the guest's tap,
including an interface no snapshot names, is egress."""

import importlib.util
import json
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "egress-summary.py"
spec = importlib.util.spec_from_file_location("egress_summary", SCRIPT)
egress = importlib.util.module_from_spec(spec)
spec.loader.exec_module(egress)


def sll2_pcap(path, ifindexes):
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 256, 276))
        for ifindex in ifindexes:
            frame = (
                struct.pack(">HHIHBB8s", 0x0800, 0, ifindex, 1, 0, 6, b"\0" * 8)
                + b"\x45"
                + b"\0" * 19
            )
            out.write(struct.pack("<IIII", 0, 0, len(frame), len(frame)))
            out.write(frame)


class EgressSummaryTests(unittest.TestCase):
    def run_summary(self, ifindexes, links, allowed="virbr-hpsbx,vnet7", cap=0):
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / "egress-any.pcap"
            sll2_pcap(pcap, ifindexes)
            snapshot = Path(tmp) / "links.txt"
            snapshot.write_text(links)
            out = StringIO()
            with redirect_stdout(out):
                egress.main(
                    [str(pcap), "--allowed", allowed, "--links", str(snapshot), "--cap", str(cap)]
                )
            return json.loads(out.getvalue())

    LINKS = "12: virbr-hpsbx: <BROADCAST> mtu 1500\n40: vnet7: <BROADCAST> mtu 1500 master virbr-hpsbx\n2: ens9f0: <UP> mtu 1500\n"

    def test_bridge_and_tap_only_is_zero_egress(self):
        summary = self.run_summary([12, 40, 40, 12], self.LINKS)
        self.assertEqual(summary["packets"], 4)
        self.assertEqual(summary["off_bridge_packets"], 0)
        self.assertEqual(summary["by_interface"], {"virbr-hpsbx": 2, "vnet7": 2})

    def test_uplink_packet_is_egress(self):
        summary = self.run_summary([12, 2], self.LINKS)
        self.assertEqual(summary["off_bridge_packets"], 1)
        self.assertEqual(summary["by_interface"]["ens9f0"], 1)

    def test_unnamed_interface_is_egress_not_ignored(self):
        summary = self.run_summary([12, 99], self.LINKS)
        self.assertEqual(summary["off_bridge_packets"], 1)
        self.assertIn("ifindex-99", summary["by_interface"])

    def test_cap_reached_is_truncated(self):
        self.assertTrue(self.run_summary([12, 12], self.LINKS, cap=2)["truncated"])

    def test_unreadable_capture_is_not_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "x.pcap"
            bad.write_bytes(b"not a pcap at all, definitely")
            out = StringIO()
            with redirect_stdout(out):
                egress.main([str(bad), "--allowed", "virbr-hpsbx"])
            self.assertEqual(json.loads(out.getvalue())["off_bridge_packets"], -1)


if __name__ == "__main__":
    unittest.main()
