#!/usr/bin/env python3
"""scripts/es-doc-count-watch.py's decision (#4321), on recorded
Elasticsearch shapes -- no cluster needed."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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


class FakeCluster:
    """What the watch's four reads answer. `red` and `hidden` indices exist (ILM
    explain lists them) but are left out of _stats, as Elasticsearch 9.6 does."""

    def __init__(self, **counts: int):
        self.indices = {name: (count, f"uuid-{name}") for name, count in counts.items()}
        self.red: set[str] = set()
        self.health: dict[str, str] = {}
        self.failed_shards = 0
        self.down = False

    def __call__(self, path: str) -> dict:
        if self.down:
            raise OSError("unreachable")
        if "_ilm/policy" in path:
            return POLICIES
        if "_ilm/explain" in path:
            return {"indices": {n: {"managed": False} for n in [*self.indices, *self.red]}}
        return {
            "_shards": {"total": 2, "successful": 1, "failed": self.failed_shards},
            "indices": {
                name: {
                    "uuid": uuid,
                    "health": self.health.get(name, "green"),
                    "primaries": {"docs": {"count": count}},
                }
                for name, (count, uuid) in self.indices.items()
            },
        }


class FakeIssues:
    def __init__(self):
        self.issues: list[dict] = []
        self.posts: list[str] = []
        self.refuse = False

    def __call__(self, *args: str) -> str:
        if args[1] == "api":
            number = int(args[3].split("/issues/")[1].split("/")[0])
            (issue,) = [i for i in self.issues if i["number"] == number]
            return "".join(json.dumps(c) + "\n" for c in issue["comments"])
        verb = args[2]
        if verb == "list":
            return json.dumps(
                [{k: v for k, v in i.items() if k != "comments"} for i in self.issues]
            )
        if self.refuse:
            raise SystemExit(1)
        body = Path(args[args.index("--body-file") + 1]).read_text()
        self.posts.append(body)
        if verb == "create":
            number = len(self.issues) + 1
            self.issues.insert(0, self.issue(number, "Xore", body))
            return f"https://github.com/o/r/issues/{number}\n"
        (issue,) = [i for i in self.issues if i["number"] == int(args[3])]
        issue["comments"].append(
            {
                "author": {"login": "github-actions"},
                "body": body,
                "createdAt": "2027-01-01T00:00:00Z",
            }
        )
        return ""

    @staticmethod
    def issue(number: int, login: str, body: str) -> dict:
        return {
            "number": number,
            "author": {"login": login},
            "body": body,
            "createdAt": "2027-01-01T00:00:00Z",
            "state": "OPEN",
            "comments": [],
        }


class Runs(unittest.TestCase):
    """collect, then report, as the timer and the workflow do it."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.state = Path(self.dir.name)
        self.cluster = FakeCluster(a=100, b=50)
        self.hub = FakeIssues()

    def collect(self) -> dict:
        out: list[str] = []
        with (
            mock.patch.object(watch, "refuse_es_decoy"),
            mock.patch.object(watch, "es_get", self.cluster),
            mock.patch("builtins.print", side_effect=lambda *a, **k: out.append(str(a[0]))),
        ):
            watch.collect(self.state)
        return json.loads(out[-1])

    def report(self, report: dict, dry_run: bool = False) -> int:
        path = self.state / "report.json"
        path.write_text(json.dumps(report))
        with (
            mock.patch.object(watch, "run", self.hub),
            mock.patch.object(watch, "REPO", "o/r"),
            mock.patch.object(watch.subprocess, "run"),
            mock.patch("builtins.print"),
        ):
            try:
                return watch.report_mode(path, dry_run)
            except SystemExit as stop:
                return stop.code

    def cycle(self) -> int:
        return self.report(self.collect())

    def set(self, name: str, count: int, uuid: str | None = None):
        self.cluster.indices[name] = (count, uuid or f"uuid-{name}")

    def saved(self) -> dict:
        return json.loads((self.state / "state.json").read_text())["indices"]

    def test_a_report_that_failed_is_sent_again_and_only_once(self):
        self.cycle()
        self.set("a", 90)
        self.hub.refuse = True
        self.assertEqual(self.cycle(), 1)
        self.hub.refuse = False
        self.assertEqual(self.cycle(), 0)
        self.assertEqual(self.cycle(), 0)
        self.assertEqual(len(self.hub.posts), 1)
        self.assertIn("| `a` | a | 100 | 90 |", self.hub.posts[0])

    def test_a_dry_run_marks_nothing_as_reported(self):
        self.cycle()
        self.set("a", 90)
        self.report(self.collect(), dry_run=True)
        self.assertEqual(self.hub.posts, [])
        self.cycle()
        self.assertEqual(len(self.hub.posts), 1)

    def test_an_unreadable_cluster_still_sends_what_is_waiting(self):
        self.cycle()
        self.set("a", 90)
        self.collect()  # its report never arrived
        self.cluster.down = True
        self.assertEqual(self.cycle(), 1)
        self.assertEqual(len(self.hub.posts), 1)

    def test_a_loss_that_comes_back_is_reported_again(self):
        self.cycle()
        for count in (90, 100, 90):
            self.set("a", count)
            self.cycle()
        self.assertEqual(len(self.hub.posts), 2)

    def test_only_our_own_texts_count_as_reported(self):
        self.cycle()
        self.set("a", 90)
        report = self.collect()
        marker = f"<!-- doc-count-findings: {report['findings'][0]['id']} -->"
        self.hub.issues = [FakeIssues.issue(7, "someone", marker)]
        self.report(report)
        self.assertEqual(len(self.hub.posts), 1)

    def test_a_closed_issue_of_our_own_counts_as_reported(self):
        self.cycle()
        self.set("a", 90)
        self.cycle()
        self.hub.issues[0]["state"] = "CLOSED"
        self.cycle()
        self.assertEqual(len(self.hub.posts), 1)

    def test_a_waiting_finding_ends_after_its_days(self):
        self.cycle()
        self.set("a", 90)
        self.collect()
        path = self.state / "state.json"
        doc = json.loads(path.read_text())
        doc["pending"][0]["seen_at"] = "2020-01-01T00:00:00Z"
        path.write_text(json.dumps(doc))
        self.assertEqual(self.collect()["findings"], [])

    def test_an_incomplete_read_keeps_the_last_baseline_and_fails(self):
        self.cycle()
        del self.cluster.indices["b"]
        self.cluster.red = {"b"}
        report = self.collect()
        self.assertEqual(report["findings"], [])
        self.assertIn("b", " ".join(report["gaps"]))
        self.assertEqual(self.report(report), 1)
        self.assertEqual(sorted(self.saved()), ["a", "b"])
        # b turns out to be gone: still compared with the complete baseline.
        self.cluster.red = set()
        self.assertEqual([f["index"] for f in self.collect()["findings"]], ["b"])

    def test_a_red_count_or_a_failed_shard_is_not_a_complete_read(self):
        self.cycle()
        self.set("a", 40)
        self.cluster.health["a"] = "red"
        report = self.collect()
        self.assertEqual((report["findings"], bool(report["gaps"])), ([], True))
        self.cluster.health = {}
        self.set("a", 100)
        self.cluster.failed_shards = 1
        self.assertTrue(self.collect()["gaps"])
        self.assertEqual(self.saved()["a"]["docs"], 100)

    def test_one_loss_over_incomplete_runs_is_one_report_a_deeper_one_another(self):
        self.cycle()
        self.cluster.failed_shards = 1
        for count in (90, 90, 95):
            self.set("a", count)
            self.cycle()
        self.assertEqual(len(self.hub.posts), 1)
        self.set("a", 10)
        self.cycle()
        self.assertEqual(len(self.hub.posts), 2)

    def test_the_same_name_with_another_identity_is_not_the_same_index(self):
        self.cycle()
        self.set("a", 500, "uuid-other")
        (finding,) = self.collect()["findings"]
        self.assertEqual((finding["index"], "docs_after" in finding), ("a", False))
        self.assertIn("replaced", finding["reason"])

    def test_a_baseline_from_before_identities_still_compares(self):
        (self.state / "state.json").write_text(
            json.dumps({"taken_at": "x", "indices": {"a": {"docs": 100}, "b": {"docs": 50}}})
        )
        self.assertEqual(self.collect()["findings"], [])
        self.assertEqual(self.saved()["a"]["uuid"], "uuid-a")

    def test_a_report_of_an_older_collect_step_is_still_posted(self):
        # The installed helper is updated after the workflow's report step.
        finding = {"index": "a", "family": "a", "docs_before": 9, "docs_after": 1, "reason": "r"}
        old = {
            "checked_at": "2027-01-01T01:00:00Z",
            "previous_at": "2027-01-01T00:00:00Z",
            "indices": 1,
            "documents": 1,
            "findings": [finding],
            "retention": [],
        }
        self.assertEqual(self.report(old), 0)
        self.assertEqual(len(self.hub.posts), 1)

    def test_many_findings_are_posted_in_parts(self):
        self.cluster = FakeCluster(**{f"i{n:04d}": 5 for n in range(400)})
        self.cycle()
        for name in list(self.cluster.indices):
            self.set(name, 1)
        self.cycle()
        self.assertEqual(len(self.hub.posts), 3)
        self.assertTrue(all(len(body) < 60_000 for body in self.hub.posts))
        self.cycle()
        self.assertEqual(len(self.hub.posts), 3)


if __name__ == "__main__":
    unittest.main()
