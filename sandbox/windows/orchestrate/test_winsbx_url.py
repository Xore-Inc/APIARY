"""#4221/#4223: URL runs, the Browser-only check and the tools collection on
the Windows sandbox host (winsbx.py). Stdlib unittest."""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import winsbx  # noqa: E402

URL = "https://evil.example/login?a=1&b=%27x"
SHA = hashlib.sha256(URL.encode()).hexdigest()


def marker(**over):
    body = {
        "version": 1,
        "route": "browser-check",
        "sha256": SHA,
        "options": {
            "duration_seconds": 60,
            "browser": "edge",
            "network_mode": "guarded",
            "interactivity": "off",
        },
        "target": {"kind": "url", "url": URL, "mode": "open"},
        "tools": [],
    }
    body.update(over)
    return json.dumps(body)


class UrlTests(unittest.TestCase):
    def test_public_urls_pass_and_private_or_odd_ones_are_refused(self):
        self.assertEqual(winsbx.check_url(URL), URL)
        for bad in (
            "http://127.0.0.1/",
            "http://10.1.2.3/",
            "http://[::1]/",
            "http://192.168.7.20:9243/",
            "ftp://x.example/",
            "https://u:p@x.example/",
            "https://x.example/'",
            "https://x.example/ a",
            "http://nas.local/",
            "http://printer/",
            "https://x.example:22/",
            "http://169.254.169.254/",
        ):
            with self.assertRaises(winsbx.RunOptionError, msg=bad):
                winsbx.check_url(bad)

    def test_the_marker_hash_must_be_the_hash_of_its_url(self):
        target = winsbx.parse_marker_target(marker())
        self.assertEqual(
            (target["kind"], target["url"], target["route"]), ("url", URL, "browser-check")
        )
        with self.assertRaises(winsbx.RunOptionError):
            winsbx.parse_marker_target(marker(sha256="a" * 64))
        with self.assertRaises(winsbx.RunOptionError):
            winsbx.parse_marker_target(marker(target={"kind": "file"}))
        self.assertEqual(
            winsbx.parse_marker_target(json.dumps({"route": "windows-sandbox"}))["kind"], "file"
        )

    def test_url_options_take_a_browser_and_no_file_options(self):
        opts = winsbx.normalize_options(
            {"browser": "firefox", "duration_seconds": 60}, url_run=True
        )
        self.assertEqual(opts["browser"], "firefox")
        with self.assertRaises(winsbx.RunOptionError):
            winsbx.normalize_options({"browser": "edge", "elevate": True}, url_run=True)
        with self.assertRaises(winsbx.RunOptionError):
            winsbx.normalize_options({"browser": "edge"})
        with self.assertRaises(winsbx.RunOptionError):
            winsbx.normalize_options({"browser": "netscape"}, url_run=True)

    def test_the_launcher_quotes_the_url_once_and_closes_the_browser(self):
        script = winsbx.url_launcher(URL, "edge", "download", 90)
        self.assertIn(f"$url = '{URL}'", script)
        self.assertIn("--log-net-log=", script)
        self.assertIn("taskkill.exe /im msedge.exe", script)
        self.assertIn("AddSeconds(55)", script)
        self.assertIn("downloads.txt", script)
        self.assertIn("MOZ_LOG", winsbx.url_launcher(URL, "firefox", "open", 60))
        with self.assertRaises(winsbx.RunOptionError):
            winsbx.url_launcher("https://x.example/';calc;'", "edge", "open", 60)

    def test_edge_shows_no_unsupported_flag_infobar(self):
        # #4862: --log-net-log's infobar was a tell; --test-type suppresses it.
        script = winsbx.url_launcher(URL, "edge", "open", 120)
        self.assertIn("'--test-type'", script)
        self.assertNotIn("--test-type", winsbx.url_launcher(URL, "firefox", "open", 60))

    def test_edge_starts_without_proxy_discovery_and_confirms_its_navigation(self):
        # #4793: Edge cancelled its start navigation while WPAD discovery ran.
        script = winsbx.url_launcher(URL, "edge", "open", 120)
        self.assertIn("'--no-proxy-server'", script)
        self.assertIn(
            "[System.Net.WebRequest]::DefaultWebProxy = New-Object System.Net.WebProxy", script
        )
        self.assertIn(f"$navAt = (Get-Date).AddSeconds({winsbx.NAV_CHECK_AFTER})", script)
        self.assertEqual(script.count("NavCheck }"), 1)
        self.assertIn(
            '-Method Put -Uri ("http://127.0.0.1:$cdpPort/json/new?" + [uri]::EscapeDataString($url))',
            script,
        )
        # The check runs once, before the first DOM snapshot's successor.
        self.assertLess(
            script.index("function NavCheck"), script.index("Start-Process -FilePath $exe")
        )
        firefox = winsbx.url_launcher(URL, "firefox", "open", 120)
        self.assertNotIn("NavCheck", firefox)
        self.assertNotIn("--no-proxy-server", firefox)

    def test_tools_are_checked(self):
        tools = winsbx.parse_tools([{"sha256": "a" * 64, "name": "procmon.exe"}])
        self.assertEqual(tools[0]["name"], "procmon.exe")
        for bad in (
            [{"sha256": "a" * 64, "name": "../x.exe"}],
            [{"sha256": "x", "name": "a"}],
            [{"sha256": "a" * 64, "name": "A.exe"}, {"sha256": "b" * 64, "name": "a.EXE"}],
            [{}] * 11,
        ):
            with self.assertRaises(winsbx.RunOptionError):
                winsbx.parse_tools(bad)

    def test_a_netlog_gives_the_chain_with_headers_per_hop(self):
        constants = {
            "logEventTypes": {
                "URL_REQUEST_START_JOB": 1,
                "HTTP_TRANSACTION_SEND_REQUEST_HEADERS": 2,
                "HTTP_TRANSACTION_READ_RESPONSE_HEADERS": 3,
                "URL_REQUEST_REDIRECTED": 4,
            }
        }
        events = [
            {"type": 1, "source": {"id": 7}, "params": {"url": URL, "method": "GET"}},
            {
                "type": 2,
                "source": {"id": 7},
                "params": {"line": "GET /login HTTP/1.1", "headers": ["Host: evil.example"]},
            },
            {
                "type": 3,
                "source": {"id": 7},
                "params": {"headers": ["HTTP/1.1 302 Found", "Location: https://next.example/"]},
            },
            {"type": 4, "source": {"id": 7}, "params": {"location": "https://next.example/"}},
            {
                "type": 1,
                "source": {"id": 7},
                "params": {"url": "https://next.example/", "method": "GET"},
            },
            {
                "type": 3,
                "source": {"id": 7},
                "params": {"headers": ["HTTP/1.1 200 OK", "Content-Type: text/html"]},
            },
            {
                "type": 1,
                "source": {"id": 9},
                "params": {"url": "https://next.example/app.js", "method": "GET"},
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            whole = Path(tmp) / "netlog.json"
            whole.write_text(json.dumps({"constants": constants, "events": events}))
            data = winsbx.parse_netlog(whole, URL)
            cut = Path(tmp) / "cut.json"
            cut.write_text(
                '{"constants": '
                + json.dumps(constants)
                + ',\n"events": [\n'
                + ",\n".join(json.dumps(e) for e in events)
                + ",\n"
            )
            cut_data = winsbx.parse_netlog(cut, URL)
        for d in (data, cut_data):
            self.assertEqual([h["status"] for h in d["chain"]], [302, 200])
            self.assertEqual(d["chain"][0]["redirect_to"], "https://next.example/")
            self.assertEqual(d["chain"][0]["request_headers"][0], "GET /login HTTP/1.1")
            self.assertEqual(d["final_url"], "https://next.example/")
            self.assertEqual(d["request_count"], 2)

    def test_a_firefox_log_pairs_requests_and_responses(self):
        log = "\n".join(
            [
                "2026-12-02 10:00:00.0 UTC - [Parent 1: Socket Thread]: I/nsHttp http request [",
                "2026-12-02 10:00:00.0 UTC - [Parent 1: Socket Thread]: I/nsHttp   GET /login?a=1&b=%27x HTTP/1.1",
                "2026-12-02 10:00:00.0 UTC - [Parent 1: Socket Thread]: I/nsHttp   Host: evil.example",
                "2026-12-02 10:00:00.0 UTC - [Parent 1: Socket Thread]: I/nsHttp ]",
                "2026-12-02 10:00:00.1 UTC - [Parent 1: Socket Thread]: I/nsHttp http response [",
                "2026-12-02 10:00:00.1 UTC - [Parent 1: Socket Thread]: I/nsHttp   HTTP/1.1 200 OK",
                "2026-12-02 10:00:00.1 UTC - [Parent 1: Socket Thread]: I/nsHttp ]",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "moz.log").write_text(log)
            data = winsbx.parse_moz_log(Path(tmp), URL)
        self.assertEqual(data["chain"][0]["status"], 200)
        self.assertEqual(data["chain"][0]["url"], URL)


if __name__ == "__main__":
    unittest.main()
