"""scripts/es_login.py: the login reaches https requests and never a plain-HTTP one."""

from __future__ import annotations

import base64
import http.server
import sys
import threading
import urllib.request
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import es_login  # noqa: E402


@pytest.fixture
def curlrc(tmp_path, monkeypatch):
    path = tmp_path / "user.curlrc"
    path.write_text('user = "reader:pass:word"\n')
    monkeypatch.setenv("ES_CURL_CONFIG", str(path))
    monkeypatch.delenv("ES_CA_CERT", raising=False)
    yield path
    urllib.request.install_opener(None)


def installed():
    es_login.install()
    return next(h for h in urllib.request._opener.handlers if isinstance(h, es_login._HTTPSLogin))


def test_https_requests_carry_the_login(curlrc):
    request = installed().https_request(urllib.request.Request("https://es.example:9200/"))
    expected = "Basic " + base64.b64encode(b"reader:pass:word").decode()
    assert request.unredirected_hdrs["Authorization"] == expected


def test_a_plain_http_server_never_sees_it(curlrc):
    seen = []

    class Decoy(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Decoy)
    threading.Thread(target=server.handle_request, daemon=True).start()
    es_login.install()
    urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/", timeout=5).close()
    server.server_close()
    assert seen == [None]


def test_a_file_without_a_login_is_refused(curlrc):
    curlrc.write_text("silent\n")
    with pytest.raises(SystemExit):
        es_login.install()


@pytest.mark.parametrize("name", ["tunnel", "zeek-tunnel", "ttylog"])
def test_every_backfill_uses_it(name):
    source = (SCRIPTS / f"backfill-{name}-attribution.py").read_text()
    assert "import es_login" in source and "es_login.install()" in source
