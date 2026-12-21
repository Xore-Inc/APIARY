"""#3587: Rev·Deck is built by CI (containers.yml row `revdeck`) for the ghidra stack.

The Dockerfile fetches the upstream source at a pinned commit; the installer
pins the same commit for the legacy Compose build. The two must agree, and
the image must keep running APIARY's ProxyFix shim.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = ROOT / "analysis/ghidra/revdeck-proxyfix/Dockerfile"
INSTALLER = ROOT / "analysis/ghidra/install-analysis-host.sh"
WORKFLOW = ROOT / ".github/workflows/containers.yml"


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

    def test_base_is_digest_pinned(self) -> None:
        froms = re.findall(r"(?m)^FROM (\S+)", DOCKERFILE.read_text())
        external = [f for f in froms if f != "scratch"]
        self.assertEqual(len(external), 1)
        self.assertRegex(external[0], r"@sha256:[0-9a-f]{64}$")

    def test_ci_row_builds_it(self) -> None:
        self.assertRegex(
            WORKFLOW.read_text(),
            r"- image: revdeck\n\s+context: analysis/ghidra/revdeck-proxyfix\n\s+scoped: true",
        )


if __name__ == "__main__":
    unittest.main()
