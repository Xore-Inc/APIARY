#!/usr/bin/env python3
"""What geoip-honeypot keeps of a record for port 11211 (#4656). Called by test_geoip_pipeline.sh."""

import json
import sys
import urllib.request

CLIENT, OURS, TEXT = "203.0.113.66", "198.51.100.1", "a-name-somebody-asked-for"


def stored(source: dict) -> dict:
    request = urllib.request.Request(
        f"{sys.argv[1]}/_ingest/pipeline/geoip-honeypot/_simulate",
        json.dumps({"docs": [{"_source": source}]}).encode(),
        {"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=30) as answer:  # noqa: S310
        return json.load(answer)["docs"][0]["doc"]["_source"]


def eve(kind: str, src: tuple, dst: tuple, **more) -> dict:
    return {
        "suricata": {
            "eve": {
                "event_type": kind,
                "src_ip": src[0],
                "src_port": src[1],
                "dest_ip": dst[0],
                "dest_port": dst[1],
                "proto": "TCP",
                "http": {"http_method": "get", "url": TEXT, "length": 54},
                **more,
            }
        }
    }


def file_of(name: str = TEXT) -> dict:
    return {"filename": name, "size": 54, "state": "CLOSED"}


def flow(port: int, client_port: int = 40001) -> dict:
    ends = {"src_ip": CLIENT, "src_port": client_port, "dest_ip": OURS, "dest_port": port}
    return {"flow": ends, "alert": {"signature": "a rule"}, "files": [file_of(), file_of()]}


client, port = (CLIENT, 40001), (OURS, 11211)
dropped = {
    "a request": eve("http", client, port),
    "the file of an answer, which runs the other way": eve(
        "fileinfo", port, client, fileinfo=file_of()
    ),
    "an alert on a request": eve("alert", client, port, **flow(11211)),
    "an alert on an answer": eve("alert", port, client, **flow(11211)),
}
for what, record in dropped.items():
    got = stored(record)
    assert TEXT not in json.dumps(got), f"{what}: the text is still there"
    kept = got["suricata"]["eve"]
    assert kept["http"] == {"http_method": "get", "length": 54}, f"{what}: {kept['http']}"
    assert got["destination"]["port"] == 11211, what
    assert kept.get("alert") == record["suricata"]["eve"].get("alert"), what
    for entry in [kept.get("fileinfo"), *kept.get("files", [])]:
        assert entry in (None, {"size": 54, "state": "CLOSED"}), f"{what}: {entry}"

web, from_11211 = (OURS, 80), (CLIENT, 11211)
untouched = {
    "a request to another port": eve("http", client, web),
    "a request from 11211 to another port": eve("http", from_11211, web),
    "a file sent from 11211 to another port": eve("fileinfo", from_11211, web, fileinfo=file_of()),
    "an alert on another port": eve("alert", from_11211, web, **flow(80, 11211)),
}
for what, record in untouched.items():
    got = stored(json.loads(json.dumps(record)))["suricata"]["eve"]
    assert got == record["suricata"]["eve"], f"{what}: changed to {got}"

# A sensor's own event for the port: who may read its content is decided where it is read.
event = {
    "sensor": "a-sensor",
    "src_ip": CLIENT,
    "src_port": 40001,
    "dst_port": 11211,
    "event": "get",
    "content": f"get {TEXT}",
    "url": TEXT,
    "filename": TEXT,
}
got = stored({"honeypot": dict(event)})["honeypot"]
assert {key: got.get(key) for key in event} == event, f"a sensor's event was changed to {got}"
