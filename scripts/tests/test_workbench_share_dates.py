"""#4402. Set TEST_SHARE_DATES_DOCKER=1 to run the disposable ES rehearsal."""

import datetime as dt
import json
import os
import runpy
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
M = runpy.run_path(str(ROOT / "scripts/workbench-share-dates.py"))
RUNS, ACCESS = M["INDICES"]
TAG = "fixture"
NOW = dt.datetime(2026, 12, 17, tzinfo=dt.UTC)
FUTURE = "2099-12-17T00:00:00+00:00"
PAST = "2026-01-01T00:00:00Z"


def template(index):
    source = (ROOT / "arcane/home/honeypot-init/analysis/elasticsearch-setup.sh").read_text()
    name = index.removesuffix("-v1")
    body = source.split(f'/_index_template/{name}"', 1)[1].split("--data-binary '", 1)[1]
    return json.loads(body.split("' >/dev/null", 1)[0])


def test_date_mappings_and_fixed_clock_decisions():
    shares = template(RUNS)["template"]["mappings"]["properties"]["shares"]["properties"]
    assert all(shares[key]["type"] == "date" for key in ("created_at", "expires_at", "revoked_at"))
    assert shares["revoked_at"]["ignore_malformed"]
    access = template(ACCESS)["template"]["mappings"]["properties"]
    assert access["locked_at"]["type"] == access["last_access_at"]["type"] == "date"
    assert access["entries"]["properties"]["at"]["type"] == "date"
    for value in (None, "", PAST, " ", "bad", "0"):
        assert M["live"]({"expires_at": FUTURE, "revoked_at": value}, NOW) == (value in (None, ""))
    assert not M["live"]({"expires_at": NOW.isoformat()}, NOW)


def test_refuse_a_writable_source_before_snapshot():
    def writable(method, path, body=None):
        assert method == "GET"
        return {RUNS: {"settings": {}}}

    with pytest.raises(RuntimeError, match="write block"):
        M["migrate"](writable, TAG, "backup", True)


@pytest.fixture
def cluster():
    if os.environ.get("TEST_SHARE_DATES_DOCKER") != "1":
        pytest.skip("requires a disposable Elasticsearch container")
    container = subprocess.check_output(
        [
            "docker",
            "run",
            "--rm",
            "-d",
            "-p",
            "127.0.0.1::9200",
            "--memory=2200m",
            "-e",
            "discovery.type=single-node",
            "-e",
            "xpack.security.enabled=false",
            "-e",
            "path.repo=/tmp/snapshots",
            "-e",
            "ES_JAVA_OPTS=-Xms768m -Xmx768m",
            "docker.elastic.co/elasticsearch/elasticsearch:9.5.7",
        ],
        text=True,
    ).strip()
    try:
        addr = subprocess.check_output(["docker", "port", container, "9200"], text=True).strip()
        assert addr.startswith("127.0.0.1:")

        def request(method, path, body=None):
            data = None if body is None else json.dumps(body).encode()
            req = urllib.request.Request(
                f"http://{addr}{path}",
                data=data,
                method=method,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=60) as response:
                return json.load(response)

        for _ in range(120):
            try:
                request("GET", "/")
                break
            except (OSError, urllib.error.URLError):
                time.sleep(1)
        else:
            pytest.fail("fixture cluster did not start")
        yield request
    finally:
        subprocess.run(["docker", "stop", container], check=True)


def test_snapshot_reindex_and_late_revocation(cluster):
    es = cluster
    es("PUT", "/_snapshot/backup", {"type": "fs", "settings": {"location": "/tmp/snapshots/share"}})
    for index in (RUNS, ACCESS):
        es(
            "PUT",
            f"/{index}",
            {"settings": {"number_of_replicas": 0}, "mappings": {"date_detection": False}},
        )
        es("PUT", "/_index_template/" + index.removesuffix("-v1"), template(index))
    shares = [
        {"id": "live", "expires_at": FUTURE, "created_at": PAST, "revoked_at": ""},
        {"id": "expired", "expires_at": PAST},
        {"id": "revoked", "expires_at": FUTURE, "revoked_at": PAST},
        {"id": "denied", "expires_at": FUTURE, "revoked_at": "bad"},
        {"id": "unset", "expires_at": FUTURE, "revoked_at": None},
        {"id": "late", "expires_at": FUTURE, "revoked_at": ""},
    ]
    es("PUT", f"/{RUNS}/_doc/run", {"shares": shares, "expires_at": ""})
    es(
        "PUT",
        f"/{ACCESS}/_doc/access",
        {"entries": [{"at": PAST}], "locked_at": "", "last_access_at": None},
    )
    for index in (RUNS, ACCESS):
        es("PUT", f"/{index}/_block/write")
    M["migrate"](es, TAG, "backup", True)
    dest = f"{RUNS}-dates-{TAG}"
    stored = es("GET", f"/{dest}/_doc/run")["_source"]["shares"]
    assert [M["live"](s, NOW) for s in stored] == [True, False, False, False, True, True]
    assert "revoked_at" not in stored[0]
    assert stored[3]["revoked_at"] == "bad"
    for query in [
        {"term": {"_ignored": "shares.revoked_at"}},
        {"range": {"shares.revoked_at": {"gte": PAST}}},
    ]:
        assert es("POST", f"/{dest}/_count", {"query": query})["count"] == 1
    # Simulate a writer returning during maintenance. An older copy must fail verification.
    es("PUT", f"/{RUNS}/_settings", {"index.blocks.write": False})
    shares[-1]["revoked_at"] = PAST
    es("PUT", f"/{RUNS}/_doc/run?refresh=true", {"shares": shares})
    es("PUT", f"/{RUNS}/_block/write")
    with pytest.raises(RuntimeError, match="abort cutover"):
        M["migrate"](es, TAG, "backup", False)
    M["migrate"](es, "retry", "backup", True)
    final = f"{RUNS}-dates-retry"
    assert not M["live"](es("GET", f"/{final}/_doc/run")["_source"]["shares"][-1], NOW)
    M["migrate"](es, "retry", "backup", False)
    # These are disposable fixture indices in the container created above.
    actions = []
    for name in (RUNS, ACCESS):
        actions.extend(
            [
                {"remove_index": {"index": name}},
                {"add": {"index": f"{name}-dates-retry", "alias": name, "is_write_index": True}},
            ]
        )
    assert es("POST", "/_aliases", {"actions": actions})["acknowledged"]
    es("PUT", f"/{RUNS},{ACCESS}/_settings", {"index.blocks.write": False})
    es("PUT", f"/{ACCESS}/_doc/new", {"entries": [{"at": PAST}], "locked_at": None})
    es("PUT", f"/{RUNS}/_doc/new", {"shares": [{"id": "new", "expires_at": FUTURE}]})
    es("PUT", f"/{RUNS}/_doc/null", {"shares": [{"id": "null", "revoked_at": None}]})
    assert es("GET", f"/{RUNS}/_doc/new")["_index"] == final
    assert not M["live"](es("GET", f"/{RUNS}/_doc/run")["_source"]["shares"][-1], NOW)
