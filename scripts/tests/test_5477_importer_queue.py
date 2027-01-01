"""The importer of files cut out of network traffic loses none of them:
APIARY#5477 (a failed store is tried again), #5562 (a content whose record
expired is stored again), #5593 (a new log under an old name is read from its
start)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import tempfile
import unittest
from http import client
from pathlib import Path
from urllib import error

CONFIGS = Path(__file__).resolve().parents[2] / "swarm/stacks/elk/configs"
SPEC = importlib.util.spec_from_file_location(
    "extracted_file_importer_queue", CONFIGS / "extracted-file-importer.py"
)
assert SPEC and SPEC.loader
IMPORTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(IMPORTER)


def refusal(code: int) -> error.HTTPError:
    return error.HTTPError("https://es", code, "refused", {}, None)


class Store:
    """The index as the importer talks to it."""

    def __init__(self) -> None:
        self.files: dict[str, dict] = {}  # sha256 -> document
        self.creates: list[str] = []
        self.status: dict = {}
        self.down = False
        self.fail_next: list[Exception] = []
        self.refuse: dict[str, int] = {}  # sha256 -> HTTP status

    def __call__(self, path: str, body: bytes, content_type: str = "application/json"):
        if self.down:
            raise error.URLError("unreachable")
        sent = json.loads(body)
        if path.endswith("/_search"):
            wanted = sent["query"]["terms"]["file.hash.sha256"]
            found = [{"key": sha, "doc_count": 1} for sha in wanted if sha in self.files]
            return {
                "hits": {"total": {"value": len(found)}},
                "aggregations": {"stored": {"buckets": found}},
            }
        if path.startswith("/dashboard-extracted-files-status-v1/"):
            self.status = sent
            return {}
        index, action, sha = path.strip("/").split("/")
        assert (index.startswith("extracted-files-v1-"), action) == (True, "_create"), path
        if self.fail_next:
            raise self.fail_next.pop(0)
        if sha in self.refuse:
            raise refusal(self.refuse[sha])
        if sha in self.files:
            raise refusal(409)
        self.files[sha] = sent
        self.creates.append(sha)
        return {"result": "created"}


class Case(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.logs, self.carved = root / "logs", root / "carved"
        self.logs.mkdir()
        self.carved.mkdir()
        self.store = Store()
        self.patch("FILES_LOG_DIR", self.logs)
        self.patch("EXTRACT_DIR", self.carved)
        self.patch("STATE_PATH", root / "state" / "extracted-files.json")
        self.patch("es_post", self.store)
        self.patch("log", lambda message: None)
        self.state = IMPORTER.load_state()

    def patch(self, name: str, value) -> None:
        old = getattr(IMPORTER, name)
        setattr(IMPORTER, name, value)
        self.addCleanup(setattr, IMPORTER, name, old)

    def carve(self, name: str, data: bytes) -> str:
        (self.carved / name).write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def line(name: str, **more) -> str:
        return json.dumps({"extracted": name, "fuid": name, "uid": "C1", **more}) + "\n"

    def write_log(self, *names: str, log: str = "files.log") -> None:
        with (self.logs / log).open("a") as handle:
            handle.write("".join(self.line(name) for name in names))

    def cycle(self) -> int:
        shipped = IMPORTER.import_once(self.state)
        IMPORTER.save_state(self.state)
        return shipped

    def restart(self) -> None:
        self.state = IMPORTER.load_state()


class RetryTest(Case):
    def test_a_store_that_failed_once_is_tried_again_and_once_only(self) -> None:
        a, b = self.carve("a", b"one"), self.carve("b", b"two")
        self.write_log("a", "b")
        self.store.fail_next = [refusal(503)]
        self.assertEqual(self.cycle(), 1)
        self.restart()  # no new lines
        self.assertEqual(self.cycle(), 1)
        self.assertEqual(sorted(self.store.creates), sorted([a, b]))
        self.assertEqual(self.cycle(), 0)
        self.assertEqual(self.store.status["waiting"], 0)

    def test_a_record_the_store_refuses_for_good_is_counted_and_holds_nothing_up(self) -> None:
        a, b = self.carve("a", b"one"), self.carve("b", b"two")
        self.write_log("a", "b")
        self.store.refuse[a] = 400
        self.assertEqual(self.cycle(), 1)
        self.assertEqual(self.store.creates, [b])
        self.assertEqual((self.store.status["waiting"], self.store.status["refused"]), (0, 1))

    def test_a_refused_sign_in_is_not_for_good(self) -> None:
        a = self.carve("a", b"one")
        self.write_log("a")
        self.store.refuse[a] = 403
        self.cycle()
        self.assertEqual((self.store.status["waiting"], self.store.status["refused"]), (1, 0))

    def test_a_file_that_never_appears_is_given_up_and_counted(self) -> None:
        self.write_log("gone")
        self.cycle()
        self.assertEqual(self.store.status["waiting"], 1)
        self.patch("GIVE_UP_SECONDS", 0)
        self.cycle()
        self.assertEqual((self.store.status["waiting"], self.store.status["gone"]), (0, 1))

    def test_a_full_list_stops_the_reading_and_says_so_and_loses_nothing(self) -> None:
        self.patch("QUEUE_MAX", 3)
        names = [f"f{i}" for i in range(8)]
        digests = [self.carve(name, name.encode()) for name in names]
        self.write_log(*names)
        self.store.down = True
        self.cycle()
        self.restart()
        self.cycle()
        self.assertEqual(len(self.state["queue"]), 3)
        status = IMPORTER.status(self.state)
        self.assertEqual((status["waiting"], status["reading_paused"]), (3, True))
        self.assertTrue(status["oldest_since"])
        self.store.down = False
        for _ in range(4):
            self.cycle()
        self.assertEqual(sorted(self.store.creates), sorted(digests))
        self.assertEqual(
            (self.store.status["waiting"], self.store.status["reading_paused"]), (0, False)
        )


class OutageTest(Case):
    def test_a_store_that_times_out_or_breaks_off_gives_up_nothing(self) -> None:
        a = self.carve("a", b"one")
        self.write_log("a")
        self.patch("GIVE_UP_SECONDS", 0)  # as if it had waited for long
        for failure in (
            TimeoutError("timed out"),
            ConnectionResetError(),
            client.IncompleteRead(b""),
        ):
            self.store.fail_next = [failure]
            self.cycle()
            status = IMPORTER.status(self.state)
            self.assertEqual((status["waiting"], status["gone"]), (1, 0), failure)
        self.cycle()
        self.assertEqual(self.store.creates, [a])

    def test_a_given_up_file_is_counted_once_through_an_outage(self) -> None:
        self.carve("a", b"one")
        self.write_log("gone", "a")
        self.store.down = True
        self.patch("GIVE_UP_SECONDS", 0)
        for _ in range(3):
            self.cycle()
            self.restart()
        status = IMPORTER.status(self.state)
        self.assertEqual((status["waiting"], status["gone"]), (1, 1))


class ExpiryTest(Case):
    def test_a_content_without_a_record_is_stored_again_and_one_with_a_record_is_not(self) -> None:
        a, b = self.carve("a", b"one"), self.carve("b", b"two")
        self.write_log("a", "b")
        self.assertEqual(self.cycle(), 2)
        del self.store.files[a]  # the index dropped it with its age
        self.write_log("a", "b")
        self.restart()
        self.assertEqual(self.cycle(), 1)
        self.assertEqual(self.store.creates, [a, b, a])


class RemovedLogTest(Case):
    def test_a_log_removed_before_it_was_read_to_the_end_is_counted(self) -> None:
        self.patch("QUEUE_MAX", 1)
        for name in ("a", "b"):
            self.carve(name, name.encode())
        self.write_log("a", "b")
        self.store.down = True
        self.cycle()
        (self.logs / "files.log").rename(self.logs / "files-old.log")  # a rotation loses nothing
        self.cycle()
        self.assertEqual(IMPORTER.status(self.state)["unread_logs_removed"], 0)
        (self.logs / "files-old.log").unlink()  # its retention does
        self.cycle()
        self.restart()
        self.cycle()
        self.assertEqual(IMPORTER.status(self.state)["unread_logs_removed"], 1)

    def test_a_log_read_to_its_end_may_go(self) -> None:
        self.carve("a", b"one")
        self.write_log("a")
        self.cycle()
        (self.logs / "files.log").unlink()
        self.cycle()
        self.assertEqual(self.store.status["unread_logs_removed"], 0)


class LogIdentityTest(Case):
    def stored(self) -> list:
        self.restart()
        self.cycle()
        return self.store.creates

    def digests(self, *names: str) -> list:
        return [self.carve(name, name.encode()) for name in names]

    def replace_log(self, *names: str) -> None:
        new = self.logs / "new"
        new.write_text("".join(self.line(name) for name in names))
        new.replace(self.logs / "files.log")

    def test_a_new_log_of_the_same_size_or_larger_is_read_from_its_start(self) -> None:
        a, b, c, d = self.digests("a", "b", "c", "d")
        self.write_log("a")
        self.cycle()
        self.replace_log("b")  # same size
        self.assertEqual(self.stored(), [a, b])
        self.replace_log("c", "d")  # larger
        self.assertEqual(self.stored(), [a, b, c, d])

    def test_a_log_rewritten_in_place_is_read_from_its_start(self) -> None:
        a, b = self.digests("a", "b")
        self.write_log("a")
        self.cycle()
        with (self.logs / "files.log").open("r+") as handle:
            handle.write(self.line("b"))
        self.assertEqual(self.stored(), [a, b])

    def test_a_rotated_log_is_finished_and_nothing_is_read_twice(self) -> None:
        a, b, c = self.digests("a", "b", "c")
        self.write_log("a")
        self.cycle()
        self.write_log("b")
        (self.logs / "files.log").rename(self.logs / "files.2027-01-01.log")
        self.write_log("c")
        queued = []
        self.patch(
            "find_extracted",
            lambda record, real=IMPORTER.find_extracted: (
                queued.append(record["extracted"]),
                real(record),
            )[1],
        )
        self.assertEqual(self.stored(), [a, b, c])
        self.assertEqual(sorted(set(queued)), ["b", "c"])

    def test_the_position_of_the_old_state_is_kept(self) -> None:
        _, b = self.digests("a", "b")
        self.write_log("a")
        offset = (self.logs / "files.log").stat().st_size
        self.write_log("b")
        IMPORTER.STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        IMPORTER.STATE_PATH.write_text(
            json.dumps({"seen": ["x"], "offsets": {"files.log": offset}})
        )
        self.assertEqual(self.stored(), [b])

    def test_the_document_still_carries_the_bytes(self) -> None:
        a = self.digests("a")[0]
        self.write_log("a")
        self.cycle()
        self.assertEqual(base64.b64decode(self.store.files[a]["file"]["bytes"]), b"a")


if __name__ == "__main__":
    unittest.main()
