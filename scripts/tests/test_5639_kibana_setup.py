"""APIARY#5639, #5393, #5581: the Kibana set-up job against a stand-in Kibana.

The job is started as arcane/home/honeypot-init/compose.yml starts it, so these
tests judge what it writes and how it ends, not how it is written. What a real
Kibana does with it is tried by tests/elasticsearch/test_kibana_setup.py.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover
    HAVE_YAML = False

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "arcane/home/honeypot-init"
USER, PASSWORD = "apiary-kibana-setup", "stand-in"
OWN = "honeypot-events"


class StandIn:
    """The part of Kibana's API the job uses, held in memory. Like Kibana it
    keeps a saved search's content in `tabs` and refuses the internal settings
    address to a caller from outside."""

    def __init__(self) -> None:
        self.views: dict[str, dict] = {}
        self.objects: dict[tuple[str, str], dict] = {}
        self.default: str | None = None
        self.refuse: tuple[str, str] | None = None
        # Compact, as Kibana sends it.
        self.status_text = '{"status":{"overall":{"level":"available"}}}'
        self.acknowledge = True
        self.keep_default = False
        self.redirect: str | None = None
        self.writes: list[tuple[str, str]] = []
        self.seen: list[tuple[str, str]] = []
        stand_in = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                wanted = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
                if self.headers.get("Authorization") != f"Basic {wanted}":
                    status, text = 401, '{"message":"who"}'
                else:
                    status, document = stand_in.handle(self.command, self.path, body)
                    text = document if isinstance(document, str) else json.dumps(document)
                if stand_in.redirect and self.path != "/api/status":
                    status, text = 302, ""
                self.send_response(status)
                if status == 302:
                    self.send_header("Location", stand_in.redirect)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(text.encode())))
                self.end_headers()
                self.wfile.write(text.encode())

            do_GET = do_POST = do_PUT = answer

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def handle(self, method: str, path: str, body):  # noqa: ANN001, ANN201
        path = path.split("?", 1)[0]
        self.seen.append((method, path))
        if path == "/api/status":
            return 200, self.status_text
        if self.refuse == (method, path):
            return 400, {"message": "refused by the stand-in"}
        if method != "GET":
            self.writes.append((method, path))
        parts = path.strip("/").split("/")
        if parts[:3] == ["api", "data_views", "data_view"]:
            return self.data_view(method, parts[3] if len(parts) > 3 else None, body)
        if path == "/api/data_views/default":
            if method == "GET":
                return 200, {"data_view_id": self.default}
            if self.acknowledge and (body.get("force") or not self.default):
                if not self.keep_default:
                    self.default = body["data_view_id"]
            return 200, {"acknowledged": self.acknowledge}
        if parts[:2] == ["api", "saved_objects"]:
            return self.saved_object(method, (parts[2], parts[3]), body)
        return 400, {"message": f"{path} is not available with the current configuration"}

    def data_view(self, method: str, view_id: str | None, body):  # noqa: ANN001, ANN201
        if method == "POST":
            new = dict(body["data_view"])
            view_id = view_id or new.pop("id")
            new.pop("id", None)
            self.views[view_id] = {**self.views.get(view_id, {}), **new}
        if view_id not in self.views:
            return 404, {"message": "not found"}
        return 200, {"data_view": {"id": view_id, **self.views[view_id]}}

    def saved_object(self, method: str, key: tuple[str, str], body):  # noqa: ANN001, ANN201
        if method == "POST":
            attributes = dict(body["attributes"])
            if key[0] == "search":
                own = {
                    n: attributes.pop(n)
                    for n in list(attributes)
                    if n not in ("title", "description")
                }
                attributes["tabs"] = [{"id": "t1", "label": "Untitled", "attributes": own}]
            self.objects[key] = {"attributes": attributes, "references": body["references"]}
        if key not in self.objects:
            return 404, {"message": "not found"}
        return 200, {"id": key[1], "type": key[0], **self.objects[key]}


def job() -> list[str]:
    """The job's command, with the repository's file where compose mounts it."""
    service = yaml.safe_load((COMPOSE / "compose.yml").read_text())["services"][
        "honeypot-kibana-setup"
    ]
    mounted = {v.split(":")[1]: str(COMPOSE / v.split(":")[0]) for v in service["volumes"]}
    command = [mounted.get(part, part) for part in service["entrypoint"]]
    return [sys.executable if command[0] == "python3" else command[0], *command[1:]]


def run(url: str, **env: str) -> subprocess.CompletedProcess:
    settings = {
        "PATH": os.environ["PATH"],
        "KIBANA_URL": url,
        "KIBANA_USERNAME": USER,
        "KIBANA_PASSWORD": PASSWORD,
        "KIBANA_WAIT_SECONDS": "3",
        "KIBANA_REQUEST_SECONDS": "1",
        **env,
    }
    return subprocess.run(
        job(), env=settings, capture_output=True, text=True, timeout=30, check=False
    )


def panel_faults(stand_in: StandIn) -> list[str]:
    """What keeps a panel from its data view, followed the way Kibana does it."""
    faults = []
    dashboards = [key for key in stand_in.objects if key[0] == "dashboard"]
    if len(dashboards) != 2:
        return [f"{len(dashboards)} dashboards"]
    for key in dashboards:
        dashboard = stand_in.objects[key]
        references = {r["name"]: r for r in dashboard["references"]}
        for panel in json.loads(dashboard["attributes"]["panelsJSON"]):
            name = panel["panelRefName"]
            reference = references.get(name)
            found = reference and stand_in.objects.get((reference["type"], reference["id"]))
            if not found:
                faults.append(f"{key[1]} {name}: no saved search")
                continue
            source = json.loads(
                found["attributes"]["tabs"][0]["attributes"]["kibanaSavedObjectMeta"][
                    "searchSourceJSON"
                ]
            )
            views = {
                r["name"]: r["id"] for r in found["references"] if r["type"] == "index-pattern"
            }
            if views.get(source.get("indexRefName")) not in stand_in.views:
                faults.append(f"{reference['id']}: no data view")
    return faults


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class KibanaSetupTest(unittest.TestCase):
    def setUp(self) -> None:
        self.kibana = StandIn()
        self.addCleanup(self.kibana.close)

    def install(self) -> None:
        done = run(self.kibana.url)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def failed(self, done: subprocess.CompletedProcess, step: str) -> None:
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn(f"FAILED at {step}", done.stderr)
        self.assertNotIn("done,", done.stdout)

    def test_every_panel_finds_its_data_view(self) -> None:
        self.install()
        self.assertEqual(panel_faults(self.kibana), [])
        self.assertEqual(self.kibana.default, OWN)

    def test_a_second_run_writes_nothing(self) -> None:
        self.install()
        self.kibana.writes.clear()
        done = run(self.kibana.url)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.kibana.writes, [])
        self.assertIn("done, 0 written", done.stdout)

    def test_searches_without_a_view_are_repaired_once(self) -> None:
        self.install()
        for key, stored in self.kibana.objects.items():
            if key[0] != "search":
                continue
            held = stored["attributes"]["tabs"][0]["attributes"]["kibanaSavedObjectMeta"]
            source = json.loads(held["searchSourceJSON"])
            del source["indexRefName"]
            held["searchSourceJSON"] = json.dumps(source)
        self.assertEqual(len(panel_faults(self.kibana)), 9)
        self.kibana.writes.clear()
        self.install()
        self.assertEqual(panel_faults(self.kibana), [])
        self.assertEqual(len(self.kibana.writes), 9)
        self.kibana.writes.clear()
        self.install()
        self.assertEqual(self.kibana.writes, [])

    def test_a_chosen_default_view_stays(self) -> None:
        self.install()
        self.kibana.views["own-data"] = {"title": "own-*", "name": "own"}
        self.kibana.default = "own-data"
        self.install()
        self.assertEqual(self.kibana.default, "own-data")

    def test_a_default_view_that_is_gone_is_replaced(self) -> None:
        self.install()
        self.kibana.default = "deleted-view"
        self.install()
        self.assertEqual(self.kibana.default, OWN)

    def test_a_default_that_is_not_acknowledged_fails(self) -> None:
        self.kibana.acknowledge = False
        self.failed(run(self.kibana.url), "default data view")

    def test_a_default_that_reads_back_differently_fails(self) -> None:
        self.kibana.keep_default = True
        self.failed(run(self.kibana.url), "default data view")

    def test_a_refused_request_fails_and_names_its_step(self) -> None:
        self.install()
        requests = [r for r in dict.fromkeys(self.kibana.seen) if r[1] != "/api/status"]
        self.assertGreater(len(requests), 20)
        for request in requests:
            with self.subTest(request=request):
                self.kibana.views.clear()
                self.kibana.objects.clear()
                self.kibana.default = None
                if request[1].startswith("/api/data_views/data_view/"):
                    step = f"data view {request[1].rsplit('/', 1)[1]}"
                elif request[1].startswith("/api/saved_objects/"):
                    step = "saved {} {}".format(*request[1].split("/")[3:5])
                elif request[1] == "/api/data_views/default":
                    step = "default data view"
                else:
                    step = "data view "
                self.kibana.refuse = request
                done = run(self.kibana.url)
                self.failed(done, step)
                self.assertIn("HTTP 400: ", done.stderr)

    def test_a_redirect_is_not_followed(self) -> None:
        other = StandIn()
        self.addCleanup(other.close)
        self.kibana.redirect = f"{other.url}/elsewhere"
        done = run(self.kibana.url)
        self.failed(done, "data view honeypot-events")
        self.assertIn("HTTP 302", done.stderr)
        self.assertEqual(other.seen, [])

    def test_an_address_that_is_not_http_fails(self) -> None:
        self.failed(run("file:///etc/hostname"), "settings")

    def test_a_healthy_part_does_not_count_as_available(self) -> None:
        self.kibana.status_text = json.dumps(
            {"status": {"overall": {"level": "degraded"}, "core": {"level": "available"}}},
            separators=(",", ":"),
        )
        done = run(self.kibana.url)
        self.failed(done, "wait for Kibana")
        self.assertIn("degraded", done.stderr)
        self.assertEqual(self.kibana.writes, [])

    def test_a_differently_formatted_status_counts(self) -> None:
        self.kibana.status_text = json.dumps(
            {"status": {"overall": {"level": "available"}}}, indent=4
        )
        self.install()

    def test_a_status_that_is_not_json_fails(self) -> None:
        self.kibana.status_text = "<html>not ready</html>"
        self.failed(run(self.kibana.url), "wait for Kibana")

    def test_nothing_listens(self) -> None:
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            port = unused.getsockname()[1]
            self.failed(run(f"http://127.0.0.1:{port}"), "wait for Kibana")

    def test_a_listener_that_never_answers(self) -> None:
        with socket.socket() as silent:
            silent.bind(("127.0.0.1", 0))
            silent.listen(16)
            self.failed(run(f"http://127.0.0.1:{silent.getsockname()[1]}"), "wait for Kibana")


if __name__ == "__main__":
    unittest.main()
