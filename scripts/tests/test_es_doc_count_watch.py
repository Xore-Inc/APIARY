#!/usr/bin/env python3
"""scripts/es-doc-count-watch.py's decision (#4321), on recorded
Elasticsearch shapes -- no cluster needed."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "es_doc_count_watch", ROOT / "scripts" / "es-doc-count-watch.py"
)
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)

DAY = 86_400_000
# 2026-11-28T00:00:20Z, when suricata-v2-alert-2026.11.28 was created.
CREATED = 1795824020000


def stats(counts: dict[str, int]) -> dict:
    return {"indices": {name: {"primaries": {"docs": {"count": n}}} for name, n in counts.items()}}


def explain(policies: dict[str, str]) -> dict:
    return {
        "indices": {
            name: {"managed": True, "policy": p, "lifecycle_date_millis": CREATED}
            for name, p in policies.items()
        }
    }


POLICIES = {
    "suricata-7d": {
        "policy": {"phases": {"delete": {"min_age": "21d", "actions": {"delete": {}}}}}
    },
    "honeypot-30d": {
        "policy": {"phases": {"delete": {"min_age": "21d", "actions": {"delete": {}}}}}
    },
    "keep-forever": {"policy": {"phases": {}}},
}


class Snapshot(unittest.TestCase):
    def test_delete_due_is_lifecycle_date_plus_the_delete_min_age(self):
        snap = watch.snapshot(
            stats({"suricata-v2-alert-2026.11.28": 81120, "dead-letter-honeypot": 5}),
            explain({"suricata-v2-alert-2026.11.28": "suricata-7d"}),
            watch.delete_ages(POLICIES),
        )
        self.assertEqual(
            snap["suricata-v2-alert-2026.11.28"],
            {"docs": 81120, "policy": "suricata-7d", "delete_due_ms": CREATED + 21 * DAY},
        )
        self.assertEqual(
            snap["dead-letter-honeypot"], {"docs": 5, "policy": None, "delete_due_ms": None}
        )

    def test_durations_and_policies_without_a_delete_phase(self):
        self.assertEqual(watch.duration_ms("4d"), 4 * DAY)
        self.assertEqual(watch.duration_ms("42h"), 42 * 3_600_000)
        self.assertIsNone(watch.duration_ms("soon"))
        self.assertNotIn("keep-forever", watch.delete_ages(POLICIES))


class Compare(unittest.TestCase):
    def setUp(self):
        self.prev = {
            "suricata-v2-alert-2026.11.28": {
                "docs": 81120,
                "policy": "suricata-7d",
                "delete_due_ms": CREATED + 21 * DAY,
            },
            ".ds-honeypot-v2-2026.11.28-2026.11.28-000001": {
                "docs": 785581,
                "policy": "honeypot-30d",
                "delete_due_ms": CREATED + 21 * DAY,
            },
            "zeek-v1-conn-2026.11.27": {
                "docs": 1676465,
                "policy": "zeek-60d",
                "delete_due_ms": CREATED + 42 * DAY,
            },
            "dead-letter-honeypot": {"docs": 10, "policy": None, "delete_due_ms": None},
        }

    def test_a_suricata_index_removed_at_the_21_day_window_is_retention(self):
        # #4321: ILM removed Suricata at 4 days (2026-12-02T00:13:33Z) until the
        # policy followed HONEYPOT_RETENTION_DAYS=21; the delete is now due at 21.
        cur = {k: v for k, v in self.prev.items() if not k.startswith("suricata")}
        findings, retention = watch.compare(self.prev, cur, CREATED + 21 * DAY + 13 * 60_000)
        self.assertEqual(findings, [])
        self.assertEqual([r["index"] for r in retention], ["suricata-v2-alert-2026.11.28"])

    def test_a_suricata_index_gone_at_the_old_4_day_age_is_a_finding(self):
        cur = {k: v for k, v in self.prev.items() if not k.startswith("suricata")}
        findings, retention = watch.compare(self.prev, cur, CREATED + 4 * DAY + 13 * 60_000)
        self.assertEqual(retention, [])
        self.assertEqual([f["index"] for f in findings], ["suricata-v2-alert-2026.11.28"])

    def test_an_index_gone_before_its_delete_was_due_is_a_finding(self):
        cur = {k: v for k, v in self.prev.items() if not k.startswith(".ds-honeypot")}
        findings, retention = watch.compare(self.prev, cur, CREATED + 5 * DAY)
        self.assertEqual(retention, [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["family"], "honeypot-v2")
        self.assertIn("before its ILM delete was due", findings[0]["reason"])
        self.assertEqual(findings[0]["delete_due"], "2026-12-19T00:00:20Z")

    def test_an_unmanaged_index_that_disappears_is_a_finding(self):
        cur = {k: v for k, v in self.prev.items() if k != "dead-letter-honeypot"}
        findings, _ = watch.compare(self.prev, cur, CREATED + DAY)
        self.assertIn("no ILM delete phase", findings[0]["reason"])

    def test_a_count_drop_is_a_finding_and_growth_is_not(self):
        # The G4 zeek dedupe (2026-11-30) would have reported itself here.
        cur = dict(self.prev)
        cur["zeek-v1-conn-2026.11.27"] = {**self.prev["zeek-v1-conn-2026.11.27"], "docs": 341585}
        cur[".ds-honeypot-v2-2026.11.28-2026.11.28-000001"] = {
            **self.prev[".ds-honeypot-v2-2026.11.28-2026.11.28-000001"],
            "docs": 900000,
        }
        findings, _ = watch.compare(self.prev, cur, CREATED + DAY)
        self.assertEqual(
            [(f["index"], f["docs_after"]) for f in findings], [("zeek-v1-conn-2026.11.27", 341585)]
        )
        self.assertIn("1334880 document(s) fewer", findings[0]["reason"])

    def test_derived_indices_are_not_watched(self):
        self.assertFalse(
            any(p.startswith(("flow-links", "cred-reuse", "campaigns")) for p in watch.FAMILIES)
        )

    def test_every_target_is_a_wildcard(self):
        # A concrete name that ILM deleted makes _ilm/explain answer 404 and
        # turns the whole watch red; a wildcard resolves to nothing instead.
        self.assertEqual([f for f in watch.FAMILIES if "*" not in f], [])


class Report(unittest.TestCase):
    def test_the_issue_body_lists_each_finding_and_the_runbook(self):
        body = watch.issue_body(
            {
                "checked_at": "2026-12-02T01:00:00Z",
                "previous_at": "2026-12-02T00:00:00Z",
                "findings": [
                    {
                        "index": "zeek-v1-conn-2026.11.27",
                        "family": "zeek-v1-conn",
                        "docs_before": 10,
                        "docs_after": 4,
                        "reason": "6 document(s) fewer than the last run",
                    },
                    {
                        "index": "x-2026.11.30",
                        "family": "x",
                        "docs_before": 3,
                        "reason": "index is gone before its ILM delete was due",
                        "delete_due": "2026-12-21T00:00:00Z",
                    },
                ],
                "retention": [{"index": "suricata-v2-alert-2026.11.28"}],
            }
        )
        self.assertIn("| `zeek-v1-conn-2026.11.27` | zeek-v1-conn | 10 | 4 |", body)
        self.assertIn(
            "| gone | index is gone before its ILM delete was due (due 2026-12-21T00:00:00Z) |",
            body,
        )
        self.assertIn("1 index(es)", body)
        self.assertIn("Doc-count watch", body)

    def test_a_failed_collect_fails_the_report_step(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"error": "cannot read Elasticsearch: 401"}, fh)
        self.assertEqual(watch.report_mode(Path(fh.name), dry_run=True), 1)
        Path(fh.name).unlink()


if __name__ == "__main__":
    unittest.main()
