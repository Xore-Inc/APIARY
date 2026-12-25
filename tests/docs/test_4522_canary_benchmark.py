"""#4522: the scripted benchmark's verdict, cells file and carriers."""

import http.client
import importlib.util
import pathlib
import socket
import sys
import threading

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops/swarm"))
import module_pins  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_"), ROOT / "scripts" / f"{name}.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bench = load("canary-benchmark")


def test_a_delivering_mode_must_fire_and_any_other_must_not():
    assert bench.verdict("guarded", "completed", 1) == "PASS"
    assert bench.verdict("guarded", "completed", 0) == "FAIL"
    assert bench.verdict("isolated", "completed", 0) == "PASS"
    assert bench.verdict("fakenet", "completed", 0) == "PASS"
    assert bench.verdict("isolated", "completed", 1) == "FAIL"
    assert bench.verdict("guarded", "timed_out", 3) == "FAIL"


def test_the_scheduled_cells_are_well_formed():
    lines = (ROOT / "scripts" / "canary-benchmark.cells").read_text().splitlines()
    cells = [line.split("#", 1)[0].split() for line in lines]
    cells = [cell for cell in cells if cell]
    assert cells
    types = {
        "adobe_pdf",
        "ms_word",
        "ms_excel",
        "web_image",
        "windows_dir",
        "qr_code",
        "web",
        "dns",
    }
    for kind, route, _guest, mode in cells:
        assert kind in types
        assert route in ("windows-sandbox", "linux-sandbox")
        assert mode in ("guarded", "tor", "proxy", "fakenet", "isolated", "mitm")


def test_a_url_or_dns_token_is_carried_by_an_internet_shortcut(tmp_path, monkeypatch):
    record = {
        "id": "abcdefgh12345",
        "token_type": "dns",
        "token_url": "",
        "hostname": "abc1.canary.example.test",
    }
    monkeypatch.setattr(bench, "record_of", lambda token, wait=0: record)
    path, url = bench.carried("abcdefgh12345", tmp_path)
    assert url == "http://abc1.canary.example.test/"
    assert (
        pathlib.Path(path).read_bytes()
        == b"[InternetShortcut]\r\nURL=http://abc1.canary.example.test/\r\n"
    )
    record.update(token_type="web", token_url="http://canary.example.test/x/abc/post.jsp")
    assert bench.carried("abcdefgh12345", tmp_path)[1] == record["token_url"]


def test_captured_waits_for_the_run_capture_to_be_imported(monkeypatch):
    """The DNS tab is empty right after the run completes and fills once the
    capture is imported; `captured` polls until then."""
    answers = iter(
        ['{"region": {"tables": [{"rows": []}]}}'] * 2
        + ['{"region": {"tables": [{"rows": [{"id": "dns-0"}]}]}}']
    )
    monkeypatch.setattr(bench, "call", lambda *a, **k: (200, next(answers), {}))
    monkeypatch.setattr(bench.time, "sleep", lambda s: None)
    assert bench.captured("run_x", "windows-sandbox", "", "tok.example", wait=60)
    monkeypatch.setattr(bench, "call", lambda *a, **k: (200, '{"region": {"tables": []}}', {}))
    assert not bench.captured("run_x", "windows-sandbox", "", "tok.example", wait=0)


def test_the_opener_is_the_client_not_the_launcher(monkeypatch):
    tree = {
        "nodes": [
            {
                "name": "cmd.exe",
                "command_line": 'cmd /c start "" C:\\Users\\u\\Downloads\\e9cf4fbd8e76db58.docx',
                "started_at": "2026-12-18T14:46:06Z",
                "children": [
                    {
                        "name": "swriter.exe",
                        "command_line": '"swriter.exe" "-o" "C:\\Users\\u\\Downloads\\e9cf4fbd8e76db58.docx"',
                        "started_at": "2026-12-18T14:46:08Z",
                        "children": [],
                    }
                ],
            },
            {"name": "msedge.exe", "command_line": "msedge.exe --type=renderer", "children": []},
        ]
    }
    monkeypatch.setattr(bench, "call", lambda *a, **k: (200, bench.json.dumps(tree), {}))
    shown = bench.opener("run_x", "windows-sandbox", ["e9cf4fbd8e76db58"])
    assert shown == {"name": "swriter.exe", "at": "2026-12-18T14:46:08Z"}
    assert bench.opener("run_x", "windows-sandbox", ["0000000000000000"]) == {}


def test_the_outcome_separates_an_unopened_carrier_from_a_silent_one():
    assert bench.outcome("completed", 2, True) == "signal-observed"
    assert bench.outcome("completed", 0, True) == "opened-without-signal"
    assert bench.outcome("completed", 0, False) == "failed-to-open"
    assert bench.outcome("timed_out", 0, True) == "run-failed"


def test_the_summary_counts_fires_per_eligible_cell_and_per_open():
    cells = [
        {
            "mode": "guarded",
            "fires": 2,
            "opened_by": "AcroRd32.exe",
            "outcome": "signal-observed",
            "verdict": "PASS",
        },
        {
            "mode": "guarded",
            "fires": 0,
            "opened_by": "swriter.exe",
            "outcome": "opened-without-signal",
            "verdict": "FAIL",
        },
        {
            "mode": "guarded",
            "fires": 0,
            "opened_by": "",
            "outcome": "failed-to-open",
            "verdict": "FAIL",
        },
        {
            "mode": "isolated",
            "fires": 0,
            "opened_by": "WINWORD.EXE",
            "outcome": "opened-without-signal",
            "verdict": "PASS",
        },
    ]
    total = bench.summary(cells)
    assert total["fired_per_eligible"] == "1/3"
    assert total["fired_per_open"] == "1/2"
    assert total["failed"] == 2
    assert total["outcomes"]["opened-without-signal"] == 2


def test_the_sweep_retires_only_old_live_benchmark_tokens(monkeypatch):
    old = "2026-01-01T00:00:00Z"
    fresh = bench.time.strftime("%Y-%m-%dT%H:%M:%SZ", bench.time.gmtime())
    rows = [
        {
            "id": "a",
            "self_test": True,
            "memo": "[apiary self-test] bench ms_word",
            "created_at": old,
        },
        {"id": "b", "self_test": True, "memo": "bench ms_word", "created_at": fresh},
        {"id": "c", "self_test": False, "memo": "bench ms_word", "created_at": old},
        {"id": "d", "self_test": True, "memo": "test12", "created_at": old},
        {"id": "e", "self_test": True, "memo": "bench web", "created_at": old, "retired_at": old},
    ]
    monkeypatch.setattr(
        bench, "call", lambda *a, **k: (200, bench.json.dumps({"tokens": rows}), {})
    )
    gone = []
    monkeypatch.setattr(bench, "retired", lambda token: gone.append(token) or {})
    assert bench.sweep() == ["a"]
    assert gone == ["a"]


def test_the_sweep_prefix_is_the_backends():
    commit = module_pins.lock(ROOT)["apiary-backend"]["commit"]
    path = "backend-service/src/canarytokens.rs"
    src = module_pins.show("apiary-backend", commit, path).decode()
    assert f'SELF_TEST_MEMO_PREFIX: &str = "{bench.SELF_TEST_MEMO_PREFIX}";' in src


def test_a_stopped_unit_lets_the_benchmark_retire_its_token():
    """Only the timer script gets the stop signal; it hands it on to the
    benchmark and drops the tunnel after that, so the retirement gets through."""
    unit = (ROOT / "scripts" / "apiary-canary-benchmark.service").read_text()
    assert "KillMode=mixed" in unit
    timer = (ROOT / "scripts" / "canary-benchmark-timer.sh").read_text()
    assert "trap 'kill -TERM $bench 2>/dev/null; wait $bench' TERM" in timer
    assert "trap stop_forwards EXIT" in timer


def test_the_scheduled_run_reaches_the_backend_stack():
    """#5003: the timer looked up the stopped Compose backend."""
    timer = (ROOT / "scripts" / "canary-benchmark-timer.sh").read_text()
    stack = yaml.safe_load(module_pins.stack_text(ROOT, "backend-api") or "")
    for service in ("api", "mounted"):
        port = stack["services"][service]["environment"]["LISTEN_ADDR"].rsplit(":", 1)[1]
        assert f"forward {service} backend-api_{service} {port}" in timer
    assert "hp-apiary-backend" not in timer
    installer = (ROOT / "scripts" / "install-canary-benchmark.sh").read_text()
    assert "task-forward.py" in installer


def test_a_deploy_during_the_run_is_waited_out(monkeypatch):
    answers = [
        ConnectionResetError(),
        http.client.RemoteDisconnected(),
        (502, b"bad gateway", ""),
        (200, b'{"run":{"children":[{"analyzer_id":"r","state":"completed"}]}}', ""),
    ]

    def call(*_args, **_kwargs):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(bench, "call", call)
    monkeypatch.setattr(bench.time, "sleep", lambda _s: None)
    run = bench.wait_run("run_" + "a" * 64, "r", 60)
    assert run["children"][0]["state"] == "completed"


def test_a_forward_ends_the_client_connection_when_the_task_goes():
    forward = load("task-forward")
    ours, theirs = socket.socketpair()
    theirs.settimeout(10)
    forward.pump(ours, ["false"])
    assert theirs.recv(1) == b""


def test_a_gone_client_ends_the_remote_side():
    """The server keeps the connection open; only the client's end can stop it."""
    forward = load("task-forward")
    with socket.create_server(("127.0.0.1", 0)) as server:
        ours, theirs = socket.socketpair()
        bridge = forward.BRIDGE.format(port=server.getsockname()[1])
        pump = threading.Thread(target=forward.pump, args=(ours, ["bash", "-c", bridge]))
        pump.start()
        connection, _ = server.accept()
        theirs.sendall(b"question")
        assert connection.recv(8) == b"question"
        connection.sendall(b"answer")
        assert theirs.recv(6) == b"answer"
        theirs.close()
        pump.join(10)
        assert not pump.is_alive()
        connection.close()


def test_a_forward_looks_the_task_up_per_connection():
    forward = load("task-forward")
    command = forward.bridge_command("backend-api_api", 8081)
    assert "com.docker.swarm.service.name=backend-api_api " in command
    assert 'docker exec -i "$task" bash -c' in command
    for bad in ("a;b", "$(x)", "a b", ""):
        with pytest.raises(SystemExit):
            forward.bridge_command(bad, 8081)


def test_a_carrier_is_written_only_inside_its_output_dir(tmp_path):
    # Aikido AIK_py_LFI: the carrier's name comes from the token id and a fixed
    # suffix only, and its resolved path must sit directly in the output dir.
    path = bench.write_carrier(tmp_path, "abcdefgh12345", ".url", b"[InternetShortcut]\r\n")
    assert path.parent == tmp_path.resolve()
    assert path.read_bytes() == b"[InternetShortcut]\r\n"
    for token, suffix in (
        ("../etc", ".url"),
        ("abc", ".u/rl"),
        ("ABC", ".pdf"),
        ("a" * 65, ".pdf"),
    ):
        with pytest.raises(SystemExit):
            bench.write_carrier(tmp_path, token, suffix, b"x")
