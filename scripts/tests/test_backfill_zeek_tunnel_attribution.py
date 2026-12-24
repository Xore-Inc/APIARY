#!/usr/bin/env python3
"""Tests for scripts/backfill-zeek-tunnel-attribution.py (#3573).

The join rule is the one zeek_proxy_attribution.rs applies live. No
Elasticsearch: a fake serves fixed hits. Addresses are RFC 5737 documentation
addresses.
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))  # es_login
_spec = importlib.util.spec_from_file_location(
    "backfill_zeek", ROOT / "scripts" / "backfill-zeek-tunnel-attribution.py"
)
bz = importlib.util.module_from_spec(_spec)
sys.modules["backfill_zeek"] = bz
_spec.loader.exec_module(bz)

T = 1795000000
ATTACKER = "203.0.113.9"


def iso(epoch: int) -> str:
    import datetime as dt

    return dt.datetime.fromtimestamp(epoch, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def dial(at, ip=ATTACKER, via=51000, target="10.8.0.2:19023", proto="tcp", event="connect"):
    return {
        "@timestamp": iso(at + 3),
        "portbridge": {
            "time": iso(at),
            "via_port": via,
            "target": target,
            "src_ip": ip,
            "proto": proto,
            "event": event,
            "community_id": "1:attacker=",
        },
    }


def dials_of(*sources):
    d = bz.Dials()
    for s in sources:
        d.add(s)
    d.finish()
    return d


class JoinRule(unittest.TestCase):
    def test_a_dial_in_the_window_attributes_the_flow(self):
        d = dials_of(dial(T))
        self.assertEqual(d.lookup(51000, 19023, "tcp", T)["attacker"], ATTACKER)
        self.assertEqual(d.lookup(51000, 19023, "tcp", T + 20)["attacker"], ATTACKER)

    def test_a_dial_stamped_just_after_the_flow_is_its_own(self):
        d = dials_of(dial(T + bz.DIAL_LAG_SECONDS))
        self.assertIsNotNone(d.lookup(51000, 19023, "tcp", T))
        d = dials_of(dial(T + bz.DIAL_LAG_SECONDS + 1))
        self.assertIsNone(d.lookup(51000, 19023, "tcp", T))

    def test_an_old_dial_of_a_reused_port_is_refused(self):
        d = dials_of(dial(T))
        self.assertIsNotNone(d.lookup(51000, 19023, "tcp", T + bz.MAX_DIAL_AGE_SECONDS))
        self.assertIsNone(d.lookup(51000, 19023, "tcp", T + bz.MAX_DIAL_AGE_SECONDS + 1))

    def test_target_and_transport_must_match(self):
        d = dials_of(dial(T))
        self.assertIsNone(d.lookup(51000, 5060, "tcp", T), "another sensor")
        self.assertIsNone(
            d.lookup(51000, 19023, "udp", T), "TCP and UDP ports are separate namespaces"
        )
        self.assertIsNone(d.lookup(51001, 19023, "tcp", T), "another port")

    def test_the_newest_of_several_dials_wins(self):
        d = dials_of(dial(T, ip="198.51.100.1"), dial(T + 10, ip=ATTACKER))
        self.assertEqual(d.lookup(51000, 19023, "tcp", T + 12)["attacker"], ATTACKER)

    def test_refresh_lines_and_incomplete_records_are_not_dials(self):
        d = dials_of(dial(T, event="refresh"), {"portbridge": {"via_port": 1}}, {"portbridge": {}})
        self.assertIsNone(d.lookup(51000, 19023, "tcp", T))


class Documents(unittest.TestCase):
    def test_uid_comes_from_the_log_or_the_first_connection_of_a_file(self):
        self.assertEqual(bz.uid_of({"uid": "Cabc"}), "Cabc")
        self.assertEqual(bz.uid_of({"conn_uids": ["Cdef", "Cghi"]}), "Cdef")
        self.assertIsNone(bz.uid_of({}))

    def test_the_write_marks_the_recovery_and_keeps_the_tunnel_peer(self):
        doc = bz.update_doc({"attacker": ATTACKER, "key": "1:k="}, "10.8.0.1")
        self.assertEqual(doc["source"], {"ip": ATTACKER, "ip_recovered": "portbridge-join"})
        self.assertEqual(doc["network"], {"relay_ip": "10.8.0.1", "community_id_attacker": "1:k="})

    def test_families_are_told_apart_by_index(self):
        self.assertEqual(bz.family_of("zeek-proxy-v1-conn-2026.11.01"), "zeek-proxy")
        self.assertEqual(bz.family_of("zeek-v1-conn-2026.11.30"), "zeek")


class FakeES:
    """Serves one conn flow, one ssh log of it, and the dial."""

    def __init__(self):
        self.updates = []

    def scan(self, index, query, source, page=0):
        if index == "portbridge-v2-*":
            yield {"_source": dial(T)}
        elif index == bz.FLOW_INDICES:
            yield {
                "_index": "zeek-v1-conn-2026.11.30",
                "_id": "c1",
                "_source": {
                    "@timestamp": iso(T + 5),
                    "zeek": {"ts": T + 0.5, "uid": "Cuid", "id.orig_h": "10.8.0.1"},
                    "network": {"community_id": "1:relayed=", "transport": "tcp"},
                    "source": {"port": 51000},
                    "destination": {"port": 19023},
                },
            }
            yield {
                "_index": "zeek-v1-ssh-2026.11.01",
                "_id": "s1",
                "_source": {
                    "@timestamp": iso(T + 4),
                    "zeek": {"uid": "Cuid", "id.orig_h": "10.8.0.1"},
                },
            }
            yield {
                "_index": "zeek-v1-ssh-2026.11.01",
                "_id": "s2",
                "_source": {
                    "@timestamp": iso(T + 4),
                    "zeek": {"uid": "Cother", "id.orig_h": "10.8.0.1"},
                },
            }
        return

    def bulk_update(self, ops):
        self.updates.extend(ops)
        return 0

    def request(self, *a, **k):
        return {}


class EndToEnd(unittest.TestCase):
    def test_the_conn_and_its_logs_are_attributed_and_strangers_are_not(self):
        es = FakeES()
        stats = bz.run(es, T - 10, T + 10, True, rps=1e9, batch=100, log=lambda *_: None)
        written = {doc_id: doc for _, doc_id, doc in es.updates}
        self.assertEqual(set(written), {"c1", "s1"})
        self.assertEqual(written["s1"]["source"]["ip"], ATTACKER)
        self.assertEqual(stats["conn_attributed"], 1)
        self.assertEqual(stats["protocol_attributed"], 1)
        self.assertEqual(stats["protocol_no_connection"], 1)

    def test_a_dry_run_writes_nothing(self):
        es = FakeES()
        stats = bz.run(es, T - 10, T + 10, False, rps=1e9, batch=100, log=lambda *_: None)
        self.assertEqual(es.updates, [])
        self.assertEqual(stats["conn_attributed"], 1)


if __name__ == "__main__":
    unittest.main()
