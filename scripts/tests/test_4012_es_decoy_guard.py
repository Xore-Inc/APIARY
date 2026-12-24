#!/usr/bin/env python3
"""Test the ES decoy guard (#4012).

The multipot Elasticsearch decoy (7.17.9, cluster `nexusai-logging-prod`) is
indistinguishable from a real cluster for tools and agents by design. Every
script that takes an ES URL carries a copy of the guard in
scripts/lib/es_decoy_guard.py (Python) or scripts/lib/es-decoy-guard.sh (shell)
that refuses an endpoint announcing that banner. Scripts are installed and run
one file at a time (`python3 -I`, systemd units), so they cannot import a shared
module: the block is copied, and this suite keeps the copies identical, makes
sure no script that takes an ES URL lacks it, and runs it against a local
server that plays the decoy, a secured cluster and an open non-decoy cluster.

Usage: scripts/tests/test_4012_es_decoy_guard.py
"""

import json
import re
import subprocess
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent
PY_BLOCK = (SCRIPTS / "lib" / "es_decoy_guard.py").read_text()
SH_BLOCK = (SCRIPTS / "lib" / "es-decoy-guard.sh").read_text()

PY_USERS = [
    "audit-sensor-event-coverage.py",
    "backfill-ttylog-attribution.py",
    "backfill-tunnel-attribution.py",
    "backfill-zeek-tunnel-attribution.py",
    "payload-samples-store.py",
    "sensor-freshness-watch.py",
    "workbench-owner-migration.py",
    "es-operator-state-backup.py",
    "es-doc-count-watch.py",
    "upstream-knowledge-sync.py",
    "sigma_feeds.py",
]
SH_USERS = ["backfill-source-ip.sh", "reset-logs.sh"]
# Takes no ES URL from the operator: es-security-provision.py derives the shim
# address itself and only ever talks to that. boot-smoke-image.sh starts a stub
# Elasticsearch of its own and points the image under test at that.
# quickstart.py takes no URL: it only talks to the stack it started on `apiary-es`.
# pipeline-latency.py takes a curl command (often through `docker exec`, where a
# probe from here would reach the wrong machine): it asks for the banner through
# that command and refuses the decoy itself.
EXEMPT = {
    "es-security-provision.py",
    "boot-smoke-image.sh",
    "quickstart.py",
    "pipeline-latency.py",
}

DECOY = {
    "name": "es-logs-01",
    "cluster_name": "nexusai-logging-prod",
    "cluster_uuid": "x",
    "version": {"number": "7.17.9", "build_flavor": "default"},
    "tagline": "You Know, for Search",
}
OPEN_REAL = {"name": "n", "cluster_name": "docker-cluster", "version": {"number": "9.5.7"}}


def block_of(text, begin, end):
    start = text.index(begin)
    return text[start : text.index(end, start) + len(end)]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        mode = self.server.mode
        if mode == "secured":
            body, code = b'{"error":{"type":"security_exception"},"status":401}', 401
        else:
            body, code = json.dumps(DECOY if mode == "decoy" else OPEN_REAL).encode(), 200
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Server:
    def __init__(self, mode):
        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.mode = mode
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def load_py_guard():
    ns = {}
    exec(compile(PY_BLOCK, "es_decoy_guard.py", "exec"), ns)  # noqa: S102 -- our own file
    return ns["refuse_es_decoy"]


class CopiesTest(unittest.TestCase):
    def test_every_python_copy_is_identical_to_the_canonical_block(self):
        canon = block_of(
            PY_BLOCK, "# --- es decoy guard (#4012) ---", "# --- end es decoy guard ---"
        )
        for name in PY_USERS:
            text = (SCRIPTS / name).read_text()
            self.assertEqual(
                block_of(text, "# --- es decoy guard (#4012) ---", "# --- end es decoy guard ---"),
                canon,
                name,
            )
            self.assertIn(
                "refuse_es_decoy(",
                text.split("# --- end es decoy guard ---", 1)[1],
                f"{name} never calls it",
            )

    def test_every_shell_copy_is_identical_to_the_canonical_block(self):
        canon = block_of(
            SH_BLOCK, "# --- es decoy guard (#4012) ---", "# --- end es decoy guard ---"
        )
        for name in SH_USERS:
            text = (SCRIPTS / name).read_text()
            self.assertEqual(
                block_of(text, "# --- es decoy guard (#4012) ---", "# --- end es decoy guard ---"),
                canon,
                name,
            )
            self.assertRegex(
                text.split("# --- end es decoy guard ---", 1)[1],
                r"es_refuse_decoy",
                f"{name} never calls it",
            )

    def test_no_script_that_takes_an_es_url_lacks_the_guard(self):
        takes_url = re.compile(r'ES_URL|ELASTICSEARCH_URL|"--es"|\bes_url=')
        for path in sorted(SCRIPTS.glob("*.py")) + sorted(SCRIPTS.glob("*.sh")):
            if path.name in EXEMPT or path.name in PY_USERS or path.name in SH_USERS:
                continue
            if takes_url.search(path.read_text()):
                self.fail(
                    f"{path.name} takes an ES URL but has no decoy guard (add it, or list it in EXEMPT with the reason)"
                )


class PythonGuardTest(unittest.TestCase):
    def setUp(self):
        self.refuse = load_py_guard()

    def test_the_decoy_is_refused_and_named(self):
        with Server("decoy") as s, self.assertRaises(SystemExit) as ctx:
            self.refuse(s.url)
        message = str(ctx.exception)
        self.assertIn("nexusai-logging-prod", message)
        self.assertIn("9200", message, "says where the real cluster is")

    def test_credentials_in_the_url_are_not_echoed(self):
        with Server("decoy") as s:
            user, secret = (
                "operator",
                "hunter" + "2",
            )  # built at runtime: no credential-shaped URL literal
            url = s.url.replace("http://", "http://" + user + ":" + secret + "@")
            with self.assertRaises(SystemExit) as ctx:
                self.refuse(url)
        self.assertNotIn(secret, str(ctx.exception))
        self.assertNotIn(user, str(ctx.exception))

    def test_a_secured_cluster_passes(self):
        with Server("secured") as s:
            self.refuse(s.url)

    def test_an_open_cluster_that_is_not_the_decoy_passes(self):
        with Server("real") as s:
            self.refuse(s.url)

    def test_an_unreachable_endpoint_is_left_to_the_tool(self):
        self.refuse("http://127.0.0.1:1")

    def test_https_is_never_probed(self):
        # The decoy is plain HTTP; an https URL (the shim) is not probed, so no
        # certificate verification is bypassed to look at it.
        with Server("decoy") as s:
            self.refuse(s.url.replace("http://", "https://"))


class ShellGuardTest(unittest.TestCase):
    def run_guard(self, mode):
        with Server(mode) as s:
            return subprocess.run(
                [
                    "bash",
                    "-c",
                    f'source "{SCRIPTS}/lib/es-decoy-guard.sh"; es_refuse_decoy "{s.url}"; echo passed',
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )

    def test_the_decoy_is_refused_with_exit_2(self):
        proc = self.run_guard("decoy")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("nexusai-logging-prod", proc.stderr)
        self.assertNotIn("passed", proc.stdout)

    def test_a_secured_cluster_passes(self):
        proc = self.run_guard("secured")
        self.assertEqual((proc.returncode, proc.stdout.strip()), (0, "passed"), proc.stderr)

    def test_an_open_cluster_that_is_not_the_decoy_passes(self):
        proc = self.run_guard("real")
        self.assertEqual((proc.returncode, proc.stdout.strip()), (0, "passed"), proc.stderr)


if __name__ == "__main__":
    unittest.main()
