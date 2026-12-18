"""#4522: the scripted benchmark's verdict, cells file and carriers."""

import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "canary_benchmark", ROOT / "scripts" / "canary-benchmark.py"
)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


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
