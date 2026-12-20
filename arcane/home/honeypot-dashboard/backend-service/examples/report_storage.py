"""Disposable local Elasticsearch comparison. Requires Docker and requests."""

import base64
import hashlib
import random
import statistics
import subprocess
import time

import requests

IMAGE = "docker.elastic.co/elasticsearch/elasticsearch:9.6.0"


def check(condition):
    if not condition:
        raise AssertionError("report storage invariant failed")


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def measure(action):
    start = time.perf_counter()
    action()
    return round((time.perf_counter() - start) * 1000, 2)


def compare(url, container):
    session = requests.Session()
    session.trust_env = False

    def api(method, path, body=None, missing=False):
        response = session.request(method, url + path, json=body, timeout=90)
        if missing and response.status_code == 404:
            return None
        if not response.ok:
            print(response.text[:500])
        response.raise_for_status()
        return response.json()

    for _ in range(90):
        try:
            api("GET", "/")
            break
        except requests.RequestException:
            time.sleep(1)
    else:
        raise RuntimeError("Elasticsearch failed to start")

    fields = {
        "id": "keyword",
        "definition_id": "keyword",
        "name": "text",
        "template": "keyword",
        "theme": "keyword",
        "title": "text",
        "size_bytes": "long",
        "created_at": "date",
        "origin": "keyword",
        "pdf_base64": "binary",
        "sha256": "keyword",
    }
    for index in ("legacy", "meta", "payload"):
        api(
            "PUT",
            "/" + index,
            {
                "settings": {"number_of_replicas": 0},
                "mappings": {"properties": {k: {"type": v} for k, v in fields.items()}},
            },
        )

    def publish(key, data, split=True, interrupt=False):
        meta = {
            "id": key,
            "size_bytes": len(data),
            "created_at": "2026-01-01T00:00:00Z",
            "origin": "manual",
            "title": "Synthetic",
            "name": "Demo",
            "template": "overview",
            "theme": "dark",
        }
        payload = {"id": key, "pdf_base64": base64.b64encode(data).decode("ascii")}
        if split:
            meta["sha256"] = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
            # Per-report immutable ownership, default request translog durability.
            result = api("PUT", "/payload/_create/" + key, payload)
            check(result["_shards"]["successful"] == 1)
            if interrupt:
                return
            api("PUT", "/meta/_create/" + key, meta)
        else:
            api("PUT", "/legacy/_create/" + key, meta | payload)

    def download(index, key, prefix=""):
        meta = api("GET", f"/{prefix}{index}/_doc/{key}")["_source"]
        source = (
            meta if "pdf_base64" in meta else api("GET", f"/{prefix}payload/_doc/{key}")["_source"]
        )
        data = base64.b64decode(source["pdf_base64"], validate=True)
        if len(data) != meta["size_bytes"] or (
            "pdf_base64" not in meta
            and base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
            != meta.get("sha256")
        ):
            raise ValueError("invalid report")
        return data

    def listing(index):
        return api(
            "POST",
            f"/{index}/_search?request_cache=false",
            {
                "size": 10000,
                "sort": [{"created_at": "asc"}],
                "_source": {"excludes": ["pdf_base64"]} if index == "legacy" else True,
            },
        )

    rng = random.Random(4690)
    for i in range(4):
        data = rng.randbytes(12 << 20)
        for split in (False, True):
            publish(f"r{i}", data, split)
    api("POST", "/_refresh")
    api("POST", "/_flush")
    for index, indices in (("legacy", "legacy"), ("meta", "meta,payload")):
        size = api("GET", f"/{indices}/_stats/store")["_all"]["primaries"]["store"]["size_in_bytes"]
        repo = "/_snapshot/" + index
        directory = "/usr/share/elasticsearch/backup/" + index
        api("PUT", repo, {"type": "fs", "settings": {"location": directory}})
        result = api(
            "PUT",
            repo + "/sample?wait_for_completion=true",
            {"indices": indices, "include_global_state": False},
        )
        check(result["snapshot"]["state"] == "SUCCESS")
        snap = docker("exec", container, "du", "-sb", directory).split()[0]

        def restore(repo=repo, indices=indices):
            result = api(
                "POST",
                repo + "/sample/_restore?wait_for_completion=true",
                {
                    "indices": indices,
                    "include_global_state": False,
                    "rename_pattern": "(.+)",
                    "rename_replacement": "restored_$1",
                },
            )
            check(result["snapshot"]["shards"]["failed"] == 0)

        print(index, "index bytes", size, "snapshot bytes", snap, "restore ms", measure(restore))
        check(download(index, "r3", "restored_") == data)

    for index in ("legacy", "meta"):
        check(len(listing(index)["hits"]["hits"]) == 4)
        check(download(index, "r3") == data)
    for index in ("legacy", "meta"):
        fetch = [listing(index)["took"] for _ in range(9)]
        latency = [measure(lambda index=index: download(index, "r3")) for _ in range(9)]
        print(
            index,
            "median ES took ms",
            statistics.median(fetch),
            "download ms",
            statistics.median(latency),
        )

    # Writers stopped for recovery. Scan one bounded page per call.
    def sweep(after=None):
        query = {"size": 2, "_source": False, "sort": ["id"]}
        if after is not None:
            query["search_after"] = after
        hits = api("POST", "/payload/_search", query)["hits"]["hits"]
        for hit in hits:
            if api("GET", "/meta/_doc/" + hit["_id"], missing=True) is None:
                api("DELETE", "/payload/_doc/" + hit["_id"])
        return hits[-1]["sort"] if hits else None

    publish("lost", b"interrupted", interrupt=True)
    check(api("GET", "/meta/_doc/lost", missing=True) is None)
    publish("a", b"same")
    publish("b", b"same")
    api("DELETE", "/meta/_doc/a")
    api("POST", "/_refresh")
    cursor = None
    for _ in range(5):
        cursor = sweep(cursor)
        if cursor is None:
            break
    for key in ("lost", "a"):
        check(api("GET", "/payload/_doc/" + key, missing=True) is None)
    check(download("meta", "b") == b"same")
    for patch in ({"size_bytes": 5}, {"sha256": "bad", "size_bytes": 4}, {"sha256": None}):
        api("POST", "/meta/_update/b", {"doc": patch})
        try:
            download("meta", "b")
        except ValueError:
            continue
        raise AssertionError("corrupt report accepted")

    # Mixed reads and reverse migration use the original identifiers.
    for i in range(4):
        key = f"r{i}"
        legacy = api("GET", "/restored_legacy/_doc/" + key)["_source"]
        if i % 2:
            api("PUT", "/restored_meta/_doc/" + key, legacy)
        pdf = download("meta", key, "restored_")
        check(pdf == download("legacy", key, "restored_"))
        doc = api("GET", "/restored_meta/_doc/" + key)["_source"]
        doc.pop("sha256", None)
        doc["pdf_base64"] = base64.b64encode(pdf).decode("ascii")
        check(doc == legacy)
        api("PUT", "/restored_legacy/_doc/" + key, doc)
        check(download("legacy", key, "restored_") == pdf)
    print("recovery, integrity, mixed reads and rollback passed")


if __name__ == "__main__":
    instance = docker(
        "run",
        "--rm",
        "-d",
        "-p",
        "127.0.0.1::9200",
        "--memory=3000m",
        "-e",
        "discovery.type=single-node",
        "-e",
        "xpack.security.enabled=false",
        "-e",
        "path.repo=/usr/share/elasticsearch/backup",
        "-e",
        "ES_JAVA_OPTS=-Xms1280m -Xmx1280m",
        IMAGE,
    )
    try:
        compare("http://" + docker("port", instance, "9200/tcp"), instance)
    finally:
        docker("stop", instance)
