"""#3478: the decoy check asks ordinary questions and the watch reports a miss."""

import contextlib
import importlib.util
import json
import socket
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parents[2]


def load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look their module up there
    spec.loader.exec_module(module)
    return module


check = load("apiary_decoy_check", "apiary-decoy-check.py")
watch = load("sensor_freshness_watch_3478", "sensor-freshness-watch.py")
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


def stamp(minutes_ago: int) -> str:
    return (NOW - timedelta(minutes=minutes_ago)).isoformat()


def test_only_the_decided_services_are_asked():
    # Mail, FTP, DNS, printer and SNMP were decided 2026-12-24. TFTP, SMB,
    # POP3, IMAP and the Elasticsearch decoys are not asked.
    left_out = {69, 110, 143, 445, 9200, 9201}
    assert not left_out & {decoy.port for decoy in check.DECOYS.values()}


def test_no_mail_is_ever_handed_over():
    sent = b"".join(check.DECOYS["mail"].then).upper()
    assert b"DATA" not in sent and b"RCPT" not in sent and b"BDAT" not in sent


def test_a_mail_dialogue_waits_for_each_reply():
    sock = mock.MagicMock()
    sock.__enter__.return_value = sock
    sock.recv.side_effect = [b"220 x\r\n", b"250 x\r\n", b"250 ok\r\n", b"221 bye\r\n"]
    with mock.patch.object(check.socket, "create_connection", return_value=sock):
        assert check.ask(check.DECOYS["mail"], "192.0.2.10") == b"220 x\r\n"
    assert [c.args[0] for c in sock.sendall.call_args_list] == list(check.DECOYS["mail"].then)


def test_a_udp_decoy_is_asked_with_one_datagram():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))

    def once():
        with server:
            query, peer = server.recvfrom(512)
            server.sendto(query[:2] + b"\x81\x80" + query[4:], peer)

    threading.Thread(target=once, daemon=True).start()
    decoy = check.Decoy(
        server.getsockname()[1], "dns-honeypot", "x", check.dns_answer, check.dns_query, udp=True
    )
    with mock.patch.dict(check.DECOYS, {"t": decoy}):
        assert check.one_check("t", "127.0.0.1")["ok"] is True


@pytest.mark.parametrize(
    "name", [n for n, d in check.DECOYS.items() if d.send and n not in ("redis", "socks")]
)
def test_requests_build(name):
    assert check.DECOYS[name].send()


def test_no_request_carries_a_login():
    for decoy in check.DECOYS.values():
        if decoy.send:
            request = decoy.send().lower()
            assert b"auth" not in request and b"password" not in request and b"user " not in request


def serve(answer: bytes) -> int:
    server = socket.create_server(("127.0.0.1", 0))

    def once():
        with server, server.accept()[0] as peer:
            peer.sendall(answer)

    threading.Thread(target=once, daemon=True).start()
    return server.getsockname()[1]


def one(answer: bytes) -> dict:
    decoy = check.Decoy(serve(answer), "cowrie", "an SSH version line", check.starts(b"SSH-2.0-"))
    with mock.patch.dict(check.DECOYS, {"t": decoy}):
        return check.one_check("t", "127.0.0.1")


def test_right_wrong_and_refused_answers():
    assert one(b"SSH-2.0-x\r\n")["ok"] is True
    wrong = one(b"nope\r\n")
    assert (wrong["ok"], wrong["got"]) == (False, "'nope\\r\\n'")
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    decoy = check.Decoy(port, "cowrie", "x", check.starts(b"x"))
    with mock.patch.dict(check.DECOYS, {"t": decoy}):
        refused = check.one_check("t", "127.0.0.1")
    assert refused == {
        "at": refused["at"],
        "ok": False,
        "got": "nothing (ConnectionRefusedError)",
    }


def test_the_sender_waits_its_turn_and_retries_a_miss_sooner(tmp_path):
    conf, state = tmp_path / "conf", tmp_path / "state.json"
    conf.write_text("target = 192.0.2.1\nenabled = ssh, modbus\n")
    asked = []

    def answer(name, target):
        asked.append(name)
        return {"at": datetime.now(UTC).isoformat(), "ok": name == "ssh", "got": "x"}

    with (
        mock.patch.object(check, "CONF", str(conf)),
        mock.patch.object(check, "STATE", str(state)),
        mock.patch.object(check, "SPREAD_SECONDS", 0),
        mock.patch.object(check, "one_check", side_effect=answer),
    ):
        check.main()
        assert asked == []  # a first turn is never at once
        record = json.loads(state.read_text())
        for decoy in record["decoys"].values():
            wait = datetime.fromisoformat(decoy["next"]) - datetime.now(UTC)
            assert -60 <= wait.total_seconds() <= 90 * 60
            decoy["next"] = datetime(2000, 1, 1, tzinfo=UTC).isoformat()
        state.write_text(json.dumps(record))
        check.main()
        check.main()
        assert sorted(asked) == ["modbus", "ssh"]
        decoys = json.loads(state.read_text())["decoys"]
        wait = {
            n: (datetime.fromisoformat(c["next"]) - datetime.now(UTC)).total_seconds() / 60
            for n, c in decoys.items()
        }
        assert 39 <= wait["ssh"] <= 90 and 9 <= wait["modbus"] <= 20
        assert "192.0.2.1" not in state.read_text()
        conf.unlink()
        check.main()
        assert not state.exists()


@pytest.mark.parametrize("target", ["example.org", "localhost", "192.0.2.1/24", "192.0.2.1:22"])
def test_the_target_has_to_be_an_address(tmp_path, target):
    conf = tmp_path / "conf"
    conf.write_text(f"target = {target}\nenabled = ssh\n")
    with pytest.raises(SystemExit, match="address"):
        check.read_conf(str(conf))


def test_a_slow_answer_ends_at_the_deadline():
    with socket.create_server(("127.0.0.1", 0)) as server:

        def drip():
            connection, _ = server.accept()
            with connection, contextlib.suppress(OSError):
                for _ in range(100):
                    connection.sendall(b"x")
                    time.sleep(0.05)

        thread = threading.Thread(target=drip, daemon=True)
        thread.start()
        port = server.getsockname()[1]
        decoy = check.Decoy(port, "cowrie", "x", check.starts(b"x"), until=b"\n")
        started = time.monotonic()
        with mock.patch.object(check, "DEADLINE", 0.3), mock.patch.dict(check.DECOYS, {"t": decoy}):
            result = check.one_check("t", "127.0.0.1")
        assert time.monotonic() - started < 3
        assert (result["ok"], result["got"]) == (False, "nothing (TimeoutError)")


def test_an_unknown_decoy_in_the_conf_is_refused(tmp_path):
    conf = tmp_path / "conf"
    conf.write_text("target = 192.0.2.1\nenabled = ssh, smtp\n")
    with pytest.raises(SystemExit, match="smtp"):
        check.read_conf(str(conf))


def state_of(*sends, updated=0) -> dict:
    return {
        "updated": stamp(updated),
        "decoys": {
            "modbus": {
                "port": 502,
                "sensor": "conpot",
                "event_port": 502,
                "expected": "a Modbus read reply",
                "sends": [
                    {"at": stamp(ago), "ok": ok, "got": "nothing (TimeoutError)"}
                    for ago, ok in sends
                ],
            }
        },
    }


def missed(state: dict, events: int) -> list[str]:
    with mock.patch.object(
        watch, "es_search", return_value={"hits": {"total": {"value": events}}}
    ) as search:
        found = watch.missed_decoys(state, NOW)
    for call in search.call_args_list:
        assert call.args[0] == "decoy-check-v1-*"
    return found


def test_two_wrong_answers_name_decoy_port_expected_and_got():
    found = missed(state_of((70, False), (20, False)), events=1)
    assert found == [
        "decoy check modbus, port 502: expected a Modbus read reply, "
        f"got nothing (TimeoutError) at {stamp(20)}"
    ]


def test_one_miss_is_not_yet_a_finding():
    assert missed(state_of((70, True), (20, False)), events=1) == []
    assert missed(state_of((70, False), (20, True)), events=1) == []


def test_right_answers_without_events_are_a_finding():
    found = missed(state_of((70, True), (20, True)), events=0)
    assert len(found) == 1 and "no event of conpot" in found[0] and "port 502" in found[0]


def test_a_fresh_send_is_not_judged_before_its_event_can_arrive():
    assert missed(state_of((70, False), (5, False)), events=0) == []


def test_a_sender_that_stopped_is_a_finding():
    found = missed(state_of((300, True), updated=300), events=1)
    assert len(found) == 1 and "has not run" in found[0]
    assert missed({}, events=0) == []


def test_a_web_request_names_the_address_it_goes_to():
    sent = []
    sock = mock.MagicMock()
    sock.__enter__.return_value = sock
    sock.sendall.side_effect = sent.append
    sock.recv.return_value = b"HTTP/1.1 200 OK\r\n"
    with mock.patch.object(check.socket, "create_connection", return_value=sock):
        check.ask(check.DECOYS["web"], "192.0.2.10")
    assert b"\r\nHost: 192.0.2.10\r\n" in sent[0]


def test_the_pipeline_knows_exactly_the_decoys_the_check_asks():
    setup = (REPO / "arcane/home/honeypot-init/analysis/elasticsearch-setup.sh").read_text()
    line = next(line for line in setup.splitlines() if '"description": "#3478:' in line)
    params = json.loads(line.strip().rstrip(","))["script"]["params"]

    asked: dict[str, set[str]] = {}
    for decoy in check.DECOYS.values():
        ports = asked.setdefault(decoy.sensor, set())
        ports.update(str(p) for p in (decoy.event_port, decoy.proxy_event_port) if p)
    assert {sensor: set(ports) for sensor, ports in params["decoys"].items()} == asked
    assert set(params["fields"]) == set(asked)
    assert set(params["wire_ports"]) == {str(d.port) for d in check.DECOYS.values()}
    assert tuple(params["agents"]) == check.AGENTS
    requests = {check.http_get().split(b" ")[1].decode() for _ in range(200)}
    assert requests == set(params["paths"])


def two_decoys(*sends) -> dict:
    state = state_of()
    modbus = state["decoys"]["modbus"]
    state["decoys"] = {
        name: {
            **modbus,
            "sends": [{"at": stamp(ago), "ok": True, "got": "x"} for n, ago in sends if n == name],
        }
        for name in ("modbus", "ssh")
    }
    return state


def findings(tmp_path, state: dict, recorded) -> list[str]:
    """`recorded(minutes_ago)` says whether that send left an event."""

    def arrived(_check, sent):
        return recorded(int((NOW - sent).total_seconds() // 60))

    (tmp_path / "state.json").write_text(json.dumps(state))
    with (
        mock.patch.object(watch, "DECOY_STATE", str(tmp_path / "state.json")),
        mock.patch.object(watch, "decoy_event_arrived", side_effect=arrived),
    ):
        return watch.decoy_findings(NOW)


def test_two_decoys_without_events_put_the_sender_on_hold(tmp_path):
    state = two_decoys(("modbus", 90), ("ssh", 40), ("modbus", 20))
    found = findings(tmp_path, state, lambda ago: ago >= 90)
    assert len(found) == 1 and "on hold" in found[0] and "modbus, ssh" in found[0]
    assert (tmp_path / "hold").exists()
    # Stays on hold, whatever arrives later.
    assert "on hold" in findings(tmp_path, state, lambda ago: True)[0]


def test_one_silent_decoy_is_a_finding_and_no_hold(tmp_path):
    state = two_decoys(("modbus", 90), ("ssh", 40), ("modbus", 20))
    found = findings(tmp_path, state, lambda ago: ago in (40, 90))
    assert not (tmp_path / "hold").exists()
    assert found == []
    state = two_decoys(("ssh", 100), ("modbus", 90), ("modbus", 20))
    found = findings(tmp_path, state, lambda ago: ago == 100)
    assert len(found) == 1 and "decoy check modbus" in found[0]
    assert not (tmp_path / "hold").exists()


def test_a_held_sender_sends_nothing_and_starts_clean(tmp_path):
    conf, state = tmp_path / "conf", tmp_path / "state.json"
    conf.write_text("target = 192.0.2.1\nenabled = modbus\n")
    state.write_text(json.dumps(state_of((70, True))))
    (tmp_path / "hold").write_text("why\n")
    with (
        mock.patch.object(check, "CONF", str(conf)),
        mock.patch.object(check, "STATE", str(state)),
        mock.patch.object(check, "one_check") as asked,
    ):
        check.main()
        assert not asked.called
        assert json.loads(state.read_text())["decoys"]["modbus"]["sends"] == []
        conf.unlink()
        check.main()
    assert not state.exists() and not (tmp_path / "hold").exists()


def test_a_udp_decoy_does_not_count_towards_the_hold(tmp_path):
    state = two_decoys(("modbus", 20), ("ssh", 40))
    state["decoys"]["ssh"]["udp"] = True
    findings(tmp_path, state, lambda ago: False)
    assert not (tmp_path / "hold").exists()


def test_a_broken_record_does_not_hide_the_other_findings(tmp_path, capsys):
    with (
        mock.patch.object(watch, "refuse_es_decoy"),
        mock.patch.object(watch, "newest_per_sensor", return_value={}),
        mock.patch.object(watch, "page_snapshots", return_value={}),
        mock.patch.object(watch, "kind_hours", return_value={}),
        mock.patch.object(watch, "zeek_errors", return_value=[]),
        mock.patch.object(watch, "decoy_findings", side_effect=ValueError("bad state")),
    ):
        watch.main()
    assert "could not be judged: bad state" in capsys.readouterr().out


def one_decoy(*agos) -> dict:
    state = two_decoys(*[("modbus", ago) for ago in agos])
    del state["decoys"]["ssh"]
    return state


def test_a_single_decoy_holds_after_two_answers_without_events(tmp_path):
    found = findings(tmp_path, one_decoy(90, 40), lambda ago: False)
    assert len(found) == 1 and "on hold" in found[0] and "modbus answered" in found[0]


def test_one_unrecorded_answer_of_a_single_decoy_sets_no_hold(tmp_path):
    findings(tmp_path, one_decoy(90, 40), lambda ago: ago == 90)
    assert not (tmp_path / "hold").exists()


def test_udp_decoys_alone_never_set_the_hold(tmp_path):
    state = one_decoy(90, 40)
    state["decoys"]["modbus"]["udp"] = True
    findings(tmp_path, state, lambda ago: False)
    assert not (tmp_path / "hold").exists()


def test_a_shell_event_may_carry_the_decoys_port_or_the_public_one():
    # A listener that takes the public address from the relay writes the public port.
    ssh = check.DECOYS["ssh"]
    record = {
        "sensor": "cowrie",
        "event_port": ssh.event_port,
        "proxy_event_port": ssh.proxy_event_port,
    }
    hit = {"hits": {"total": {"value": 1}}}
    with mock.patch.object(watch, "es_search", return_value=hit) as search:
        assert watch.decoy_event_arrived(record, datetime.now(UTC))
    filters = search.call_args.args[1]["query"]["bool"]["filter"]
    assert {"terms": {"destination.port": [2222, 22]}} in filters
