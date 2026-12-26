"""#3478: which records geoip-honeypot keeps apart as the decoy check's own.

usage: python3 decoy_check_rule.py <elasticsearch url>

The pipeline under test is the installed `geoip-honeypot`, with OWN as the
check's sender address. A record moves to decoy-check-v1-* only when it is
exactly what the check sends to that decoy; anything else from the same address
stays in its index. Either way the address is not counted as a source.

The records that move are shaped as one run of the check left them in throwaway
copies of the decoys; names and addresses are test values.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request

OWN = "203.0.113.250"
WHEN = "2026-12-24T07:00:00.000Z"
MOVED = "decoy-check-v1-2026.12.01"
AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"


def post(url: str, body: dict | None, method: str = "POST") -> dict:
    request = urllib.request.Request(
        url,
        None if body is None else json.dumps(body).encode(),
        {"Content-Type": "application/json"},
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as reply:
            return json.load(reply)
    except urllib.error.HTTPError as error:
        raise SystemExit(f"FAIL: {method} {url}: {error.code} {error.read()[:900]!r}") from None


def event(**fields) -> dict:
    """One sensor line from OWN, as the shipper delivers it."""
    line = {"src_ip": OWN, "src_port": 40000, **fields}
    line = {key: value for key, value in line.items() if value is not None}
    path = str(line.get("sensor") or "cowrie")
    if "sensorid" in line:  # conpot names itself by its log file only
        path = line.pop("persona")
    elif "connection" in line:
        path = "dionaea"
    return {"honeypot": line, "log": {"file": {"path": f"/logs/{path}/{path}.json"}}}


def relayed(**fields) -> dict:
    return event(
        fleet_peer="10.8.0.1",
        tunnel_attribution="portbridge",
        wire_community_id="1:AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        wire_src_port=40000,
        **fields,
    )


def cowrie(port: int, eventid: str, **more) -> dict:
    return relayed(
        eventid=eventid, sensor="cowrie", dst_port=port, protocol="ssh", session="s", **more
    )


def multipot(port: int, proto: str, kind: str, **more) -> dict:
    return event(sensor="multipot", proto=proto, port=port, event=kind, session="s", **more)


def web(**more) -> dict:
    line = {
        "sensor": "http-honeypot",
        "dst_port": 8080,
        "method": "GET",
        "host": "198.51.100.1",
        "path": "/robots.txt",
        "user_agent": AGENT,
        "headers": {"Accept": "*/*", "Connection": "close", "User-Agent": AGENT},
        "credential_status": "absent",
        "credential_present": False,
        "credential_indicator_match": False,
        "auth_outcome": "unknown",
        "status": 200,
        "category": "scan",
        "body_capture_state": "complete",
        "body_captured_bytes": 0,
    }
    line.update(more)
    return event(**line)


def mail(**more) -> dict:
    return relayed(
        sensor="mailoney", dst_port=25, server_name="mail.example.test", session_id="1", **more
    )


def dionaea(port: int, protocol: str, **more) -> dict:
    return relayed(
        connection={"protocol": protocol, "transport": "tcp", "type": "accept"},
        dst_port=port,
        src_hostname="",
        **more,
    )


def dns(**more) -> dict:
    line = {"event": "query", "query": "www.example.com", "qtype": 1, "rd": True, "edns": "absent"}
    line.update(more)
    return relayed(sensor="dns-honeypot", proto="dns", port=53, req_bytes=33, **line)


def rdp(**more) -> dict:
    line = {
        "event": "connect",
        "data": "AwAAEw7gAAAAAAABAAgAAwAAAA==",
        "requested_protocols": "TLS+CredSSP",
    }
    line.update(more)
    return event(sensor="rdp-honeypot", proto="rdp", port=3389, **line)


def conpot(persona: str, port: int, protocol: str, event_type: str | None, **more) -> dict:
    line = {"data": {}, **more}
    return relayed(
        persona=persona,
        sensorid="conpot",
        dst_port=port,
        protocol=protocol,
        event_type=event_type,
        session_id="s",
        **line,
    )


SLAVE = {"slave_id": 2, "function_code": 3}
COTP = "b'0300001611e0000000f600c1020100c2020102c0010a'"
OID = {"oid": "1.3.6.1.2.1.1.1.0", "val": ""}

# What one run of the check leaves behind.
OURS = {
    "ssh connect": cowrie(2222, "cowrie.session.connect"),
    "ssh closed": cowrie(2222, "cowrie.session.closed", duration_ms=0),
    "telnet connect": cowrie(2223, "cowrie.session.connect"),
    "ssh closed with its reason": cowrie(
        2222, "cowrie.session.closed", duration_ms=0, end_reason="client"
    ),
    # A listener that takes the public address from the relay writes the public port.
    "ssh connect, public port": event(
        eventid="cowrie.session.connect",
        sensor="cowrie",
        dst_port=22,
        src_port=40000,
        dst_ip="203.0.113.10",
        protocol="ssh",
        session="s",
    ),
    "telnet closed, public port": event(
        eventid="cowrie.session.closed",
        sensor="cowrie",
        dst_port=23,
        src_port=40000,
        dst_ip="203.0.113.10",
        protocol="telnet",
        session="s",
        duration_ms=0,
    ),
    "redis": multipot(6379, "redis", "connect"),
    "postgres connect": multipot(5432, "postgres", "connect"),
    "postgres": multipot(5432, "postgres", "handshake", data="SSLRequest"),
    "vnc": multipot(5900, "vnc", "connect"),
    "socks": multipot(1080, "socks5", "handshake", data="methods offered: no-auth"),
    "docker-api": multipot(
        2375, "docker", "http_request", command="GET /favicon.ico HTTP/1.1", client="curl/8.12.1"
    ),
    "web": web(),
    "mail": mail(event="envelope", command="mail from:<postmaster@example.org>"),
    "mail, with greeting": mail(
        event="envelope",
        command="mail from:<postmaster@example.org>",
        greeting="mail.example.org",
        as_sent="MAIL FROM:<postmaster@example.org>",
    ),
    "ftp": dionaea(21, "ftpd"),
    "printer": dionaea(9100, "printerd"),
    "dns": dns(),
    "rdp": rdp(),
    "modbus connect": conpot("conpot", 502, "modbus", "NEW_CONNECTION"),
    "modbus lost": conpot("conpot", 502, "modbus", "CONNECTION_LOST"),
    "modbus read": conpot(
        "conpot",
        502,
        "modbus",
        None,
        request="b'685e00000006010300010004'",
        response="b'8302'",
        data=SLAVE,
    ),
    "modbus-s7-1200": conpot(
        "conpot-s7-1200", 1502, "modbus", None, request="b'854200000006020300070004'", data=SLAVE
    ),
    "modbus-s7-1500": conpot("conpot-s7-1500", 2502, "modbus", "NEW_CONNECTION"),
    "s7": conpot("conpot", 102, "s7comm", None, request=COTP),
    "s7-1200": conpot("conpot-s7-1200", 1102, "s7comm", None, request=COTP),
    "s7-1500": conpot("conpot-s7-1500", 2102, "s7comm", "NEW_CONNECTION"),
    "snmp": conpot("conpot", 161, "snmp", "SNMPv2 Get", request=OID, response={"val": "x"}),
    "iec104": conpot("conpot-iec104", 2404, "IEC104", "NEW_CONNECTION"),
    "tank-gauge": conpot(
        "conpot-guardian",
        10001,
        "guardian_ast",
        "AST I20100",
        request="b'\\x01I20100\\n'",
        response="x",
    ),
    "heat-meter": conpot("conpot-kamstrup", 1025, "kamstrup_protocol", None, request="b'01000d'"),
    "enip": conpot("conpot", 44818, "enip", "CONNECTION_CLOSED"),
    "flow at the edge": {"portbridge": {"src_ip": OWN, "port": 502, "proto": "tcp"}},
    "flow record": {
        "suricata": {
            "eve": {
                "event_type": "flow",
                "proto": "TCP",
                "src_ip": OWN,
                "src_port": 4000,
                "dest_ip": "198.51.100.1",
                "dest_port": 502,
            }
        }
    },
    "connection record": {
        "logset": "zeek",
        "log": {"file": {"path": "/logs/zeek/conn.log"}},
        "zeek": {
            "uid": "C1",
            "proto": "tcp",
            "id.orig_h": OWN,
            "id.orig_p": 4000,
            "id.resp_h": "198.51.100.1",
            "id.resp_p": 22,
        },
    },
}

# Records that carry the sender address and are not what the check sends.
NOT_OURS = {
    "ssh sign-in": cowrie(2222, "cowrie.login.failed", username="root", password="x"),
    "ssh command": cowrie(2222, "cowrie.command.input", input="id"),
    "ssh client version": cowrie(2222, "cowrie.client.version", version="SSH-2.0-x"),
    "cowrie connect with a password": cowrie(2222, "cowrie.session.connect", password="x"),
    "cowrie upload": cowrie(2222, "cowrie.session.file_upload", shasum="a" * 64),
    "vnc sign-in": multipot(5900, "vnc", "auth_attempt", data="18609ac7"),
    "postgres other handshake": multipot(5432, "postgres", "handshake", data="CancelRequest"),
    "docker create": multipot(
        2375,
        "docker",
        "http_request",
        command="POST /containers/create HTTP/1.1",
        client="curl/8.12.1",
    ),
    "docker other client": multipot(
        2375, "docker", "http_request", command="GET / HTTP/1.1", client="python-requests/2"
    ),
    "redis command": multipot(6379, "redis", "command", command="CONFIG GET dir"),
    "multipot connect with data": multipot(6379, "redis", "connect", data="x"),
    "web post": web(method="POST", path="/"),
    "web other path": web(path="/.env"),
    "web with a query": web(query="a=1"),
    "web without a wire port": web(src_port=None),
    "web other header": web(headers={"Accept": "*/*", "X-Api-Version": "x"}),
    "web other agent": web(user_agent="x", headers={"User-Agent": "x"}),
    "web host that is a name": web(host="x.example.test"),
    "web with a sign-in": web(username="admin", password="x", credential_present=True),
    "web with a body": web(body_captured_bytes=12, body="x"),
    "another web decoy": event(sensor="galah", dst_port=8080, method="GET", path="/"),
    "mail sign-in": mail(event="login", username="u", password="p"),
    "mail other sender": mail(event="envelope", command="mail from:<a@example.net>"),
    "mail recipient": mail(event="envelope", command="rcpt to:<a@example.net>"),
    "mail message": mail(event="mail-body", body_preview="x"),
    "ftp with commands": dionaea(21, "ftpd", ftp={"commands": [{"command": "USER"}]}),
    "ftp with a sign-in": dionaea(21, "ftpd", credentials=[{"username": "a", "password": "b"}]),
    "printer as another service": dionaea(9100, "smbd"),
    "dns other name": dns(query="x.example.net"),
    "dns other type": dns(qtype=255),
    "dns with options": dns(edns="present"),
    "rdp with a user": rdp(username="administrator"),
    "rdp other request": rdp(data="AwAA"),
    "modbus write": conpot(
        "conpot",
        502,
        "modbus",
        None,
        request="b'000100000006010600010001'",
        data={"function_code": 6},
    ),
    "modbus longer read": conpot(
        "conpot", 502, "modbus", None, request="b'000100000006010300000064'"
    ),
    "s7 job": conpot("conpot", 102, "s7comm", None, request="b'0300001902f08032010000'"),
    "snmp other object": conpot(
        "conpot", 161, "snmp", "SNMPv2 Get", request={"oid": "1.3.6.1.2.1.1.5.0", "val": ""}
    ),
    "snmp set": conpot(
        "conpot", 161, "snmp", "SNMPv2 Set", request={"oid": "1.3.6.1.2.1.1.1.0", "val": "x"}
    ),
    "gauge other command": conpot(
        "conpot-guardian", 10001, "guardian_ast", "AST S60201", request="b'\\x01S60201x\\n'"
    ),
    "meter other register": conpot(
        "conpot-kamstrup", 1025, "kamstrup_protocol", None, request="b'010001'"
    ),
    "connection with a request": conpot(
        "conpot", 502, "modbus", "NEW_CONNECTION", request="b'000100000006010600010001'"
    ),
    "a decoy on a port that is not its own": conpot(
        "conpot-iec104", 502, "IEC104", "NEW_CONNECTION"
    ),
    "unknown sensor on a listed port": event(sensor="something-new", dst_port=502, event="connect"),
    "flow at the edge, udp": {"portbridge": {"src_ip": OWN, "port": 53, "proto": "udp"}},
    "alert": {
        "suricata": {
            "eve": {
                "event_type": "alert",
                "proto": "TCP",
                "src_ip": OWN,
                "src_port": 4000,
                "dest_ip": "198.51.100.1",
                "dest_port": 502,
            }
        }
    },
    "flow record to an admin port": {
        "suricata": {
            "eve": {
                "event_type": "flow",
                "proto": "TCP",
                "src_ip": OWN,
                "src_port": 4000,
                "dest_ip": "198.51.100.1",
                "dest_port": 2222,
            }
        }
    },
    "protocol record with a sign-in": {
        "logset": "zeek",
        "log": {"file": {"path": "/logs/zeek/ftp.log"}},
        "zeek": {
            "uid": "C2",
            "id.orig_h": OWN,
            "id.orig_p": 4000,
            "id.resp_h": "198.51.100.1",
            "id.resp_p": 21,
            "user": "a",
            "password": "b",
        },
    },
    "proxy access to the sign-in entry point": {
        "traefik": {
            "ClientHost": OWN,
            "entryPointName": "traefik-oidc",
            "ClientAddr": OWN + ":4000",
        }
    },
}


def simulate(url: str, pipeline: str, sources: list[dict]) -> list[tuple[str, str]]:
    reply = post(
        f"{url}/_ingest/pipeline/{pipeline}/_simulate",
        {"docs": [{"_index": "usual", "_source": source} for source in sources]},
    )
    results = []
    for doc in reply["docs"]:
        inner = doc["doc"]
        results.append((inner["_index"], inner["_source"].get("source", {}).get("ip", "-")))
    return results


def main() -> int:
    url = sys.argv[1].rstrip("/")
    failures: list[str] = []

    def expect(
        what: str, names: list[str], got: list[tuple[str, str]], want: tuple[str, str]
    ) -> None:
        failures.extend(
            f"{what} {name!r}: {result}"
            for name, result in zip(names, got, strict=True)
            if result != want
        )

    def stamped(records: dict[str, dict]) -> list[dict]:
        return [{"@timestamp": WHEN, **record} for record in records.values()]

    expect("ours", list(OURS), simulate(url, "geoip-honeypot", stamped(OURS)), (MOVED, "-"))
    expect(
        "not ours",
        list(NOT_OURS),
        simulate(url, "geoip-honeypot", stamped(NOT_OURS)),
        ("usual", "-"),
    )

    # A record without a usable timestamp is kept apart all the same.
    times = {"missing": None, "short": "2026", "text": "../../x.01-01", "number": 1798000000000}
    sources = [
        {**({} if value is None else {"@timestamp": value}), **OURS["redis"]}
        for value in times.values()
    ]
    expect(
        "timestamp",
        list(times),
        simulate(url, "geoip-honeypot", sources),
        ("decoy-check-v1-undated", "-"),
    )

    # Empty entries in the setting match nothing, neither does an empty setting.
    installed = post(f"{url}/_ingest/pipeline/geoip-honeypot", None, "GET")["geoip-honeypot"]
    empty_source = {
        "@timestamp": WHEN,
        "source": {"ip": ""},
        "destination": {"port": 6379},
        **OURS["redis"],
    }
    empty_source["honeypot"] = {**empty_source["honeypot"], "src_ip": ""}
    for setting in ("", ",", f"{OWN},", f",,{OWN},,"):
        body = {
            key: json.loads(json.dumps(installed[key])) for key in ("description", "processors")
        }
        body["processors"][0]["script"]["params"]["probe_ips"] = setting
        post(f"{url}/_ingest/pipeline/iss3478-setting", body, "PUT")
        got = simulate(
            url, "iss3478-setting", [empty_source, {"@timestamp": WHEN, **OURS["redis"]}]
        )
        if got[0][0] != "usual":
            failures.append(f"setting {setting!r}: a record without an address moved: {got[0]}")
        want = MOVED if OWN in setting else "usual"
        if got[1][0] != want:
            failures.append(f"setting {setting!r}: our record went to {got[1]}")

    # A later rewrite of a stored record must not try to move it: that would fail
    # the whole update, since the pipeline runs again on every rewrite.
    index = "honeypot-v2-2026.12.01"
    post(
        f"{url}/{index}",
        {"settings": {"index.default_pipeline": "geoip-honeypot", "index.number_of_replicas": 0}},
        "PUT",
    )
    stored = {"@timestamp": WHEN, "apiary": {"enrichment": {"schema": 1}}, **OURS["redis"]}
    post(f"{url}/{index}/_doc/old?pipeline=_none&refresh=true", stored, "PUT")
    try:
        result = post(
            f"{url}/{index}/_update_by_query?refresh=true",
            {"script": {"source": "ctx._source.touched = true"}},
        )
    except SystemExit as error:  # a failed rewrite answers with an error status
        result = {"failures": [str(error)[:200]]}
    if result.get("updated") != 1 or result.get("failures"):
        failures.append(f"rewriting a stored record failed: {result}")

    for line in failures:
        print("FAIL:", line)
    if not failures:
        print(f"ok - {len(OURS)} records of the check kept apart, {len(NOT_OURS)} others stay")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
