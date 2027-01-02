#!/usr/bin/env python3
"""Requests to the platform's own services are kept without content, and
nothing of a decoy's record is lost by it.

Made-up traffic goes through the real parts: a packet capture through Zeek with
the relay sensor's scripts, its logs and a Traefik access log through Filebeat
with the shipped filebeat.yml, into an Elasticsearch that
elasticsearch-setup.sh has set up. Every text a client or a server says in that
traffic carries a marker: `ownmark…` towards our own services, `decoymark…`
towards decoys. Then every document of every index is read:

- no `ownmark` anywhere, and no file cut out of our own services' traffic;
- the path of a public page of ours is there, its query is not;
- time, source address, method and status of every own request are there;
- each decoy record holds every field of its log line, also when it was sent to
  one of our own names.

`--configs DIR` takes the configuration from another checkout (the state before
a change must fail). `ZEEK_IMAGE` names another Zeek, e.g. the one of vps/zeek.

Elasticsearch is asked at a port published on 127.0.0.1, never at the container's
own address: a runner whose docker has a network of its own cannot reach that.
Filebeat is on an internal network only and has no way out.

Exit: 0 all as expected, 1 a difference, 2 something unmeasured. Needs docker.
"""

from __future__ import annotations

import argparse
import base64
import collections
import json
import os
import re
import signal
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NAME = f"own-service-test-{os.getpid()}"
OUR_NAME = "panel.platform.example"
VISITOR, TUNNEL, HOME = "203.0.113.9", "10.8.0.1", "10.8.0.2"
DASHBOARD, SIGN_IN, KIBANA, EVEBOX = 19092, 18080, 19601, 19636
LIMIT = 15 * 60  # the whole test, in seconds
ANSWER = 5  # one connection or answer of Elasticsearch
DECOYS = {"web": 19081, "proxied": 8090, "portal": 19082, "token": 19427, "search": 19200}


class GaveUp(Exception):
    """The limit is over or the job is being stopped."""


def give_up(number: int, _frame: object) -> None:
    raise GaveUp(f"over after {LIMIT} s" if number == signal.SIGALRM else "told to stop")


def docker(*args: str, check: bool = True) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True)
    if check and done.returncode:
        raise RuntimeError(f"docker {args[0]}: {done.stderr.strip()[-800:]}")
    return (done.stdout + done.stderr) if not check else done.stdout.strip()


def image(path: str, pattern: str) -> str:
    found = re.search(pattern, (ROOT / path).read_text())
    if not found:
        raise RuntimeError(f"no pinned image in {path}")
    return found.group(1)


# --- made-up traffic ---------------------------------------------------------


def packet(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, data=b""):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + data
    ends = bytes(map(int, src.split("."))) + bytes(map(int, dst.split(".")))
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0) + ends
    return b"\2\0\0\0\0\2\2\0\0\0\0\1\x08\0" + ip + tcp


def conversation(sport: int, dport: int, turns: list[tuple[bytes, bytes]]) -> list[bytes]:
    """One TCP connection through the tunnel: requests and their answers."""
    out, c, s = [], 1000, 5000

    def send(up: bool, flags: int, data: bytes = b"") -> None:
        nonlocal c, s
        ends = (TUNNEL, HOME, sport, dport, c, s) if up else (HOME, TUNNEL, dport, sport, s, c)
        out.append(packet(*ends, flags, data))
        step = len(data) + (1 if flags & 3 else 0)
        c, s = (c + step, s) if up else (c, s + step)

    send(True, 2)
    send(False, 18)
    send(True, 16)
    for request, answer in turns:
        for up, data in ((True, request), (False, answer)):
            for at in range(0, len(data), 1200):
                send(up, 24, data[at : at + 1200])
                send(not up, 16)
    send(True, 17)
    send(False, 17)
    send(True, 16)
    return out


def http(mark: str, method: str = "GET", host: str = OUR_NAME, more: str = "", body: str = ""):
    login = base64.b64encode(f"{mark}-login:{mark}-word".encode()).decode()
    request = (
        f"{method} /{mark}-path/x.bin?q={mark}-query&code={mark}-code HTTP/1.1\r\nHost: {host}\r\n"
        f"User-Agent: {mark}-agent\r\nReferer: https://{host}/{mark}-from?state={mark}-state\r\n"
        f"Origin: https://{mark}-origin.example\r\nCookie: s={mark}-cookie\r\n"
        f"Authorization: Basic {login}\r\nX-Forwarded-For: {VISITOR}\r\n{more}"
        f"Content-Length: {len(body)}\r\n\r\n{body}"
    )
    said = f"{mark}-answer ".encode() * 200 + bytes(range(256))
    answer = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: "
        + f'attachment; filename="{mark}-file.bin"\r\nSet-Cookie: s={mark}-set\r\n'.encode()
        + f"Content-Length: {len(said)}\r\n\r\n".encode()
        + said
    )
    return request.encode(), answer


def capture(path: Path) -> dict[str, int]:
    """Writes the packet capture; returns how many requests each side got."""
    talks, n = [], 0

    def talk(port: int, *turns: tuple[bytes, bytes]) -> None:
        nonlocal n
        n += 1
        talks.append(conversation(40000 + n, port, list(turns)))

    for port in (DASHBOARD, SIGN_IN, KIBANA, EVEBOX):
        talk(port, http(f"ownmark{port}a"), http(f"ownmark{port}b", "POST", body="ownmark-body=1"))
    talk(DASHBOARD, http("ownmarkodd", "OWNMARKVERB"))
    upgrade = (
        b"GET /ownmark-socket?t=ownmark-ticket HTTP/1.1\r\nHost: panel.platform.example\r\n"
        b"User-Agent: ownmark-agent\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: ownmark-sub\r\n"
        b"Sec-WebSocket-Extensions: ownmark-ext\r\n"
        b"Sec-WebSocket-Key: " + base64.b64encode(b"sixteen letters!") + b"\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
    )
    # Another protocol inside the WebSocket.
    banner = b"SSH-2.0-ownmark-inside\r\n"
    size = bytes([len(banner)])
    masked = b"\x82" + bytes([0x80 | len(banner)]) + b"\0\0\0\0" + banner
    talk(DASHBOARD, upgrade, (masked, b"\x82" + size + banner))
    talk(DASHBOARD, (b"ownmark-nonsense ownmark\r\n\r\n", b"ownmark-no-http\r\n\r\n"))
    for name, port in DECOYS.items():
        # One of our names, sent to a decoy: the decoy's record all the same.
        for host in (OUR_NAME, "shop.example"):
            mark = f"decoymark{name}{'own' if host == OUR_NAME else 'other'}"
            talk(port, http(mark, host=host), http(mark, "POST", host=host, body=f"{mark}-body=1"))
    with path.open("wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        now = time.time() - 600
        for data in (p for talk_ in talks for p in talk_):
            now += 0.01
            out.write(struct.pack("<IIII", int(now), int(now % 1 * 1e6), len(data), len(data)))
            out.write(data)
    return {"own": 4 * 2 + 2, "decoy": len(DECOYS) * 4}


def access_line(router: str | None, mark: str, **more) -> dict:
    line = {
        "ClientAddr": f"{VISITOR}:50123", "ClientHost": VISITOR, "ClientPort": "50123", "ClientUsername": f"{mark}-user",
        "DownstreamContentSize": 512, "DownstreamStatus": 404, "Duration": 1200, "OriginContentSize": 512,
        "OriginDuration": 900, "OriginStatus": 404, "Overhead": 300, "RequestAddr": f"{mark}.platform.example",
        "RequestContentSize": 0, "RequestCount": 7, "RequestHost": f"{mark}.platform.example", "RequestMethod": "GET",
        "RequestPath": f"/{mark}-path/list?q={mark}-query&code={mark}-code#{mark}-part", "RequestPort": "-",
        "RequestProtocol": "HTTP/2.0", "RequestScheme": "https", "RetryAttempts": 0, "ServiceAddr": f"{mark}:80",
        "ServiceName": "some@file", "ServiceURL": f"http://{mark}:80", "StartUTC": "2027-01-01T00:00:00Z",
        "StartLocal": "2027-01-01T00:00:00Z", "TLSCipher": "TLS_AES_128_GCM_SHA256", "TLSVersion": "1.3",
        "entryPointName": "websecure", "level": "info", "msg": "", "request_Referer": f"https://h/{mark}-from?s={mark}-state",
        "request_User-Agent": f"{mark}-agent", "request_Cf-Connecting-Ip": VISITOR, "request_X-Forwarded-For": VISITOR,
        "a_field_of_a_later_version": f"{mark}-new", "time": "2027-01-01T00:00:00Z",
    }  # fmt: skip
    if router:
        line["RouterName"] = router
    return {**line, **more}


def access_log() -> tuple[list[dict], list[dict], list[dict]]:
    services = [
        "honeypot-dashboard@file", "honeypot-dashboard-canonical-redirect@file", "keycloak@file", "keycloak-private@file",
        "keycloak-account-console@file", "keycloak-embedded-frames@file", "honeypot-kibana@file", "honeypot-arkime@file",
        "honeypot-evebox@file", "honeypot-tanner@file", "traefik-dashboard@file", "filebrowser@file",
        "websecure-conflicted-honeypot-dashboard@file", "websecure-keycloak@file",
    ]  # fmt: skip
    sites = ["website@file", "rust-api@file", "svelte-blog@file"]
    decoys = [
        "honeypot-hellpot-root@file", "honeypot-web@file", "websecure-conflicted-honeypot-web@file", "honeypot-snare@file",
        "honeypot-galah@file", "honeypot-http@file", "honeypot-canarytokens@file", "honeypot-canarytokens-apex@file",
        "a-decoy-added-later@file",
    ]  # fmt: skip
    own = [access_line(r, f"ownmark{i}") for i, r in enumerate(services)]
    own.append(access_line("honeypot-dashboard@file", "ownmarkverb", RequestMethod="OWNMARKVERB"))
    # No router took it: ours on an entry point inside, a visitor's on a public one.
    own += [
        access_line(None, f"ownmark{e}", entryPointName=f"traefik-{e}") for e in ("local", "oidc")
    ]
    public = [
        access_line(r, f"ownmarksite{i}", RequestPath=f"/pagemark{i}/.env?x=ownmark-query")
        for i, r in enumerate(sites)
    ]
    visits = [access_line(r, f"decoymark{i}") for i, r in enumerate(decoys)]
    visits.append(
        access_line(
            "honeypot-web@file", "decoymarkname", RequestHost=OUR_NAME, RequestAddr=OUR_NAME
        )
    )
    visits += [access_line(None, f"decoymark{e}", entryPointName=e) for e in ("web", "websecure")]
    # The one value of a line that is kept of every request: it says which came.
    for number, line in enumerate(own + public + visits):
        line["Duration"] = 1200 + number
    return own, public, visits


# --- the pipeline ------------------------------------------------------------


class Elastic:
    def __init__(self, base: str) -> None:
        self.base = base

    def ask(self, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            self.base + path, data, {"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(request, timeout=ANSWER) as answer:
            return json.load(answer)

    def everything(self) -> list[dict]:
        urllib.request.urlopen(
            urllib.request.Request(self.base + "/_refresh", method="POST"), timeout=ANSWER
        ).close()
        query = {"size": 5000, "query": {"match_all": {}}}
        return self.ask("/_all/_search?expand_wildcards=all&ignore_unavailable=true", query)[
            "hits"
        ]["hits"]


def zeek(configs: Path, work: Path, name: str, pcap: Path) -> Path:
    logs = work / name
    (logs / "extract_files").mkdir(parents=True)
    logs.chmod(0o777)
    (logs / "extract_files").chmod(0o777)
    scripts = configs / "swarm/stacks/elk/configs"
    site = "/usr/local/share/zeek-site"
    mounts = {"local.zeek": "proxy-local.zeek", "extract.zeek": "proxy-extract.zeek"}
    if (scripts / "own-services.zeek").exists():
        mounts["own-services.zeek"] = "own-services.zeek"
    args = [
        x
        for a, b in mounts.items()
        for x in ("--mount", f"type=bind,src={scripts / a},dst={site}/{b},readonly")
    ]
    base = os.environ.get("ZEEK_IMAGE") or image("vps/zeek/Containerfile", r"(?m)^FROM (\S+)")
    docker(
        "run", "--rm", "--name", f"{NAME}-zeek", "--network", "none", "--entrypoint", "sh", *args,
        "--mount", f"type=bind,src={pcap},dst=/in.pcap,readonly", "--mount", f"type=bind,src={logs},dst=/out",
        "-w", "/out", base, "-ec",
        # The plain image has no packages installed; the sensor's image has.
        "export PATH=/usr/local/zeek/bin:$PATH; d=$(mktemp -d); "
        "[ -e \"$(zeek-config --site_dir 2>/dev/null)/packages\" ] || { mkdir $d/packages; : > $d/packages/__load__.zeek; }; "
        f"ZEEKPATH=$d:$(zeek-config --zeekpath) zeek -C -r /in.pcap {site}/proxy-local.zeek; "
        "chmod -R a+rwX /out",
    )  # fmt: skip
    return logs


def records(logs: Path, kind: str = "*") -> list[dict]:
    """The rows of one kind of log, finished hours (conn.2027-….log) included."""
    found = [p for p in logs.glob(f"{kind}.*") if p.name.split(".")[0] != "capture_loss"]
    return [json.loads(line) for p in found for line in p.read_text().splitlines()]


def run(configs: Path, work: Path) -> int:
    failures = 0

    def check(ok: bool, what: str, detail: object = "") -> None:
        nonlocal failures
        print(f"{'PASS' if ok else 'FAIL'}  {what}" + ("" if ok else f"  [{str(detail)[:600]}]"))
        failures += not ok

    pcap = work / "in.pcap"
    asked = capture(pcap)
    logs = work / "logs"
    logs.mkdir()
    relay = zeek(configs, logs, "zeek-proxy", pcap)
    own, sites, visits = access_log()
    logs.chmod(0o755)
    (logs / "traefik").mkdir()
    lines = [json.dumps(x) for x in own + sites + visits]
    lines.append('{"RequestPath":"/ownmark-cut-off')
    (logs / "traefik/access.json").write_text("\n".join(lines) + "\n")

    at_sensor = [(p.name, p.read_text(errors="replace")) for p in sorted(relay.glob("*.log"))]
    bad = {name: text.lower().count("ownmark") for name, text in at_sensor if "ownmark" in text.lower()}  # fmt: skip
    check(not bad, "the relay sensor writes nothing of what was said to our own services", bad)
    carved = [p.read_bytes().lower() for p in (relay / "extract_files").iterdir()]
    check(not [1 for x in carved if b"ownmark" in x], "no file is cut out of our own traffic")
    whole = sum(b"-answer" in x for x in carved if b"decoymark" in x)
    check(whole == asked["decoy"], "every file of a decoy is still cut out", whole)
    rows = records(relay, "own_service")
    check(
        len(rows) == asked["own"] and all({"ts", "uid", "id.resp_p", "method"} <= set(r) for r in rows),
        "each own request is one row: when, which service, method", len(rows),
    )  # fmt: skip
    check("other" in {r.get("method") for r in rows}, "an invented method is not repeated")
    sockets = [set(r) for r in records(relay, "websocket")]
    check(sockets == [{"ts", "uid"} | {f"id.{x}" for x in ("orig_h", "orig_p", "resp_h", "resp_p")}], "a WebSocket is only said to have been opened", sockets)  # fmt: skip
    files = [r for r in records(relay, "files") if r.get("id.resp_p") in (DASHBOARD, KIBANA)]
    check(
        bool(files) and {r.get("disposition") for r in files} == {"skipped_own_service"},
        "files of our own services say that they were left out",
    )

    docker("network", "create", "--internal", NAME)
    docker(
        "create", "--name", f"{NAME}-es", "-p", "127.0.0.1::9200",
        "-e", "discovery.type=single-node", "-e", "xpack.security.enabled=false", "-e", "path.repo=/snapshots",
        "-e", "cluster.routing.allocation.disk.threshold_enabled=false", "-e", "ES_JAVA_OPTS=-Xms768m -Xmx768m",
        "--tmpfs", "/snapshots", image("tests/elasticsearch/test_correlation_pipeline.sh", r'ES_IMAGE="([^"]+)"'),
    )  # fmt: skip
    docker("network", "connect", "--alias", "es", NAME, f"{NAME}-es")
    docker("start", f"{NAME}-es")
    port = docker("port", f"{NAME}-es", "9200/tcp").splitlines()[0].rpartition(":")[2]
    es = Elastic(f"http://127.0.0.1:{port}")
    for _ in range(60):
        try:
            es.ask("/_cluster/health?wait_for_status=yellow&timeout=3s")
            break
        except OSError:
            time.sleep(3)
    else:
        raise RuntimeError("Elasticsearch does not answer")
    (work / ".curlrc").write_text(f"connect-timeout = {ANSWER}\n")
    setup = subprocess.run(
        ["sh", str(configs / "arcane/home/honeypot-init/analysis/elasticsearch-setup.sh")],
        env={
            **os.environ, "ELASTICSEARCH_URL": es.base, "ES_HOME_NET": "198.51.100.1", "PUBLIC_IP": "198.51.100.1",
            "HONEYPOT_RETENTION_DAYS": "21", "CURL_HOME": str(work),
        },
        capture_output=True, text=True,
    )  # fmt: skip
    if setup.returncode:
        raise RuntimeError(f"elasticsearch-setup.sh: {setup.stderr[-600:]}")
    docker(
        "run", "-d", "--name", f"{NAME}-fb", "--network", NAME, "--user", "0", "-e", "ES_HOSTS=http://es:9200",
        "--mount", f"type=bind,src={configs / 'swarm/stacks/elk/configs/filebeat.yml'},dst=/usr/share/filebeat/filebeat.yml,readonly",
        "--mount", f"type=bind,src={logs},dst=/logs,readonly", "--entrypoint", "filebeat",
        image("swarm/stacks/elk/stack.yml", r"image: (\S*filebeat\S+)"),
        "-e", "--strict.perms=false", "-E", "output.elasticsearch.ssl.enabled=false",
    )  # fmt: skip

    def not_there(docs: list[dict]) -> list[str]:
        """The lines of the logs that no document stands for."""
        by_log = collections.defaultdict(list)
        for d in docs:
            by_log[d["_source"]["logset"]].append(d["_source"])
        numbers = {s.get("traefik", {}).get("Duration") for s in by_log["traefik"]}
        rows = [s.get("zeek") for s in by_log["zeek-proxy"]]
        missing = [f"proxy log, {x.get('RouterName', 'no router')} at {x['entryPointName']}" for x in own + sites + visits if x["Duration"] not in numbers]  # fmt: skip
        if not any("-cut-off" in json.dumps(s) for s in by_log["traefik"]):
            missing.append("proxy log, the unreadable line")
        return missing + [f"sensor, {json.dumps(x)[:120]}" for x in expected if x not in rows]

    expected = records(relay)
    docs: list[dict] = []
    missing = ["everything"]
    for _ in range(40):
        time.sleep(3)
        try:
            docs = [d for d in es.everything() if "logset" in d["_source"]]
        except OSError:
            continue
        missing = not_there(docs)
        if not missing:
            break
    if not docs:
        raise RuntimeError("no document arrived")
    check(not missing, "every line of the logs has arrived", missing)
    if missing:
        last_lines()

    def family(d: dict) -> str:
        return re.sub(r"-\d{4}\.\d{2}.*$", "", d["_index"])

    count = collections.Counter(family(d) for d in docs)
    print("documents:", dict(sorted(count.items())))
    decoy = [d for d in docs if "decoymark" in json.dumps(d).lower()]
    print("decoy records by sensor:", dict(collections.Counter(d["_source"].get("event", {}).get("sensor", "?") for d in decoy)))  # fmt: skip
    check("dead-letter-honeypot" not in count, "no record was refused")

    # An unreadable line cannot be said to be anybody's: administrators only.
    said = [d for d in docs if "ownmark" in json.dumps(d["_source"]).lower()]
    cut = [d for d in said if "-cut-off" in json.dumps(d["_source"])]
    check(len(said) == len(cut), "no document holds what was said to our own services", collections.Counter(map(family, said)))  # fmt: skip
    check([family(d) for d in cut] == ["own-service-v1-proxy"], "an unreadable line is not with the decoys", cut)  # fmt: skip

    proxy = [d["_source"] for d in docs if d["_source"]["logset"] == "traefik"]
    kept = [s for s in proxy if s.get("own_service") in ("service", "site")]
    check(len(kept) == len(own) + len(sites), "every request to our own services is recorded", len(kept))  # fmt: skip
    complete = all(
        s["source"]["ip"] == VISITOR
        and s["http"]["response"]["status_code"] == 404
        and s["http"]["request"]["method"] in ("GET", "other")
        and s["network"].get("community_id")
        and s["event"]["sensor"] == "traefik"
        for s in kept
    )
    check(complete, "with address, method, status and the link to the public sensor", kept[:1])
    paths = sorted(s["url"]["path"] for s in kept if "url" in s)
    check(paths == [f"/pagemark{i}/.env" for i in range(len(sites))], "a path only for public pages, without its query", paths)  # fmt: skip

    by_mark = {}
    for s in proxy:
        mark = re.match(r"/(decoymark\w+)-path", s["traefik"].get("RequestPath", ""))
        if mark:
            by_mark[mark.group(1)] = s
    lost = []
    for line in visits:
        s = by_mark.get(line["RequestPath"][1:].split("-path")[0])
        if not s or any(s["traefik"].get(k) != v for k, v in line.items()) or s["url"]["path"] != line["RequestPath"]:  # fmt: skip
            lost.append(line.get("RouterName", "no router"))
    check(not lost, "each decoy request of the proxy log has every field of its line", lost)
    check(count["traefik-v1"] == len(visits), "the decoys' family holds the decoys' requests only", count["traefik-v1"])  # fmt: skip

    stored = [d["_source"]["zeek"] for d in docs if d["_source"]["logset"] == "zeek-proxy"]
    missing = [r for r in records(relay) if r not in stored]
    check(not missing, "every row of the relay sensor is stored as it was written", missing[:2])
    web = [r for r in records(relay, "http") if r["id.resp_p"] in DECOYS.values()]
    full = [r for r in web if all("decoymark" in str(r.get(k)) for k in ("uri", "referrer", "user_agent", "username"))]  # fmt: skip
    check(len(full) == asked["decoy"], "every decoy request of the relay sensor is complete", len(full))  # fmt: skip
    check(sum(r["host"] == OUR_NAME for r in full) == asked["decoy"] // 2, "also those sent to one of our names")  # fmt: skip
    return 1 if failures else 0


def last_lines() -> None:
    for name in (f"{NAME}-es", f"{NAME}-fb"):
        print(f"--- last lines of {name}")
        print(docker("logs", "--tail", "15", name, check=False)[-4000:])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--configs", type=Path, default=ROOT)
    configs = parser.parse_args().configs.resolve()
    try:
        docker("info")
    except (OSError, RuntimeError) as error:
        print(f"unmeasured: no docker: {error}")
        return 2
    for number in (signal.SIGALRM, signal.SIGTERM):
        signal.signal(number, give_up)
    signal.alarm(LIMIT)
    with tempfile.TemporaryDirectory() as work:
        try:
            return run(configs, Path(work))
        except (GaveUp, RuntimeError, OSError) as error:
            signal.alarm(0)
            print(f"unmeasured: {error}")
            last_lines()
            return 2
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            for name in (f"{NAME}-zeek", f"{NAME}-fb", f"{NAME}-es"):
                docker("rm", "-fv", name, check=False)
            docker("network", "rm", NAME, check=False)


if __name__ == "__main__":
    sys.exit(main())
