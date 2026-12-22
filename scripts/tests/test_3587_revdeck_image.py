"""#3587: Rev·Deck is built by CI (container-images.yml entry `revdeck`) for the ghidra stack.

The Dockerfile fetches the upstream source at a pinned commit; the installer
pins the same commit for the legacy Compose build. The two must agree, and
the image must keep running APIARY's ProxyFix shim.
"""

import importlib.util
import os
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = ROOT / "analysis/ghidra/revdeck-proxyfix/Dockerfile"
SHIM = ROOT / "analysis/ghidra/revdeck-proxyfix/wsgi_proxyfix.py"
INSTALLER = ROOT / "analysis/ghidra/install-analysis-host.sh"
IMAGES = ROOT / ".github/container-images.yml"


class RevdeckImageTest(unittest.TestCase):
    def test_dockerfile_pins_the_installer_commit(self) -> None:
        ref = re.search(r'^REVDECK_REF="([0-9a-f]{40})"$', INSTALLER.read_text(), re.M)
        self.assertIsNotNone(ref)
        add = re.search(
            r"^ADD https://github\.com/biniamf/ai-reverse-engineering\.git#([0-9a-f]{40}) /$",
            DOCKERFILE.read_text(),
            re.M,
        )
        self.assertIsNotNone(add, "the upstream ADD must pin a full commit")
        self.assertEqual(add.group(1), ref.group(1))

    def test_shim_is_baked_in_and_run(self) -> None:
        text = DOCKERFILE.read_text()
        self.assertIn("COPY wsgi_proxyfix.py /app/webui/wsgi_proxyfix.py", text)
        self.assertIn("COPY preset_prompts.js /app/webui/static/js/preset_prompts.js", text)
        self.assertIn('CMD ["gunicorn", "-c", "gunicorn.conf.py", "wsgi_proxyfix:app"]', text)
        self.assertIn("RUN python /app/webui/verify_vendor.py", text)
        self.assertRegex(text, r"(?m)^USER 10001:10001$")

    def load_shim(self, token_file: str | None):
        """Run the shim against stand-ins for the modules only the image has."""
        calls = []

        class GhidraClient:
            def _request(self, method, path, **kwargs):
                calls.append((method, path, kwargs))
                return "response"

        def module(name, **attrs):
            mod = types.ModuleType(name)
            mod.__dict__.update(attrs)
            return mod

        app = types.SimpleNamespace(wsgi_app=object(), after_request=lambda fn: fn)
        fakes = {
            "ghidra_assistant": module("ghidra_assistant", SYSTEM_PROMPT="prompt"),
            "ghidra_client": module("ghidra_client", GhidraClient=GhidraClient),
            "wsgi": module("wsgi", app=app),
            "werkzeug": module("werkzeug"),
            "werkzeug.middleware": module("werkzeug.middleware"),
            "werkzeug.middleware.proxy_fix": module(
                "werkzeug.middleware.proxy_fix", ProxyFix=lambda wsgi_app, **kw: wsgi_app
            ),
        }
        env = {} if token_file is None else {"GHIDRA_SERVICE_TOKEN_FILE": token_file}
        with mock.patch.dict(sys.modules, fakes), mock.patch.dict(os.environ, env, clear=True):
            spec = importlib.util.spec_from_file_location("wsgi_proxyfix", SHIM)
            spec.loader.exec_module(importlib.util.module_from_spec(spec))
        return GhidraClient(), calls

    def test_shim_authenticates_every_ghidra_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            token = Path(tmp) / "token"
            token.write_text("secret-value\n")
            client, calls = self.load_shim(str(token))
            self.assertEqual(client._request("GET", "/v1/jobs", params={"a": 1}), "response")
            client._request("PUT", "/x", headers={"If-Match": "3"})
            client._request("PATCH", "/x", headers=None)
            with self.assertRaises(OSError):
                self.load_shim(str(Path(tmp) / "missing"))
        auth = {"Authorization": "Bearer secret-value"}
        self.assertEqual(
            calls,
            [
                ("GET", "/v1/jobs", {"params": {"a": 1}, "headers": auth}),
                ("PUT", "/x", {"headers": {"If-Match": "3", **auth}}),
                ("PATCH", "/x", {"headers": auth}),
            ],
        )

    def test_shim_without_a_token_changes_nothing(self) -> None:
        client, calls = self.load_shim(None)
        client._request("GET", "/v1/jobs")
        self.assertEqual(calls, [("GET", "/v1/jobs", {})])

    def test_base_is_digest_pinned(self) -> None:
        froms = re.findall(r"(?m)^FROM (\S+)", DOCKERFILE.read_text())
        external = [f for f in froms if f != "scratch"]
        self.assertEqual(len(external), 1)
        self.assertRegex(external[0], r"@sha256:[0-9a-f]{64}$")

    def test_ci_row_builds_it(self) -> None:
        self.assertRegex(
            IMAGES.read_text(),
            r"- image: revdeck\n\s+context: analysis/ghidra/revdeck-proxyfix\n",
        )


if __name__ == "__main__":
    unittest.main()
