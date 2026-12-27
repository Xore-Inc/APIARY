"""Add-ons of an additional source: the checks, the generated parts and the guards (#5510)."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("additional", ROOT / "scripts/additional_addons.py")
additional = importlib.util.module_from_spec(spec)
spec.loader.exec_module(additional)

DIGEST = "ghcr.io/example/banner@sha256:" + "a" * 64


def source(folder: Path, **change) -> Path:
    """A source with one example add-on."""
    values = {"port": 19700, "public": 9999, "cidr": "10.200.200.0/24", "dir": "add-banner"}
    values |= {"image": DIGEST, "proxy": True} | change
    (folder / "addons/banner").mkdir(parents=True, exist_ok=True)
    (folder / "addons/banner/stack.yml").write_text(
        f"services:\n  banner:\n    image: {values['image']}\n"
    )
    port = {"stack": "sensor-banner", "port": values["port"], "proto": "tcp"}
    if values["public"]:
        port |= {"public_port": values["public"], "proxy_protocol": values["proxy"]}
    (folder / "platform.json").write_text(
        json.dumps(
            {
                "stacks": [{"name": "sensor-banner", "path": "addons/banner/stack.yml"}],
                "ports": [port],
                "subnets": [{"stack": "sensor-banner", "cidr": values["cidr"]}],
                "sources": [{"sensor": "banner", "dir": values["dir"]}],
                "sensors": [{"id": "banner", "kind": "Banner", "what": "A banner"}],
            }
        )
    )
    return folder


class Checks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def refused(self, part: str, **change):
        with self.assertRaisesRegex(additional.Problem, part):
            additional.load(source(self.folder, **change), "banner")

    def test_a_good_add_on_is_taken(self):
        addon = additional.load(source(self.folder), "banner")
        self.assertEqual(addon["log_dir"], "add-banner")
        self.assertEqual(additional.public(addon), [("tcp", 9999)])

    def test_what_is_refused(self):
        self.refused("host port", port=19099)
        self.refused("subnet", cidr="10.200.48.0/24")
        self.refused("is taken", public=22)
        self.refused("PROXY", proxy=False)
        self.refused("log folder", dir="banner")
        self.refused("digest", image="ghcr.io/example/banner:latest")
        self.refused("no digest yet", image="ghcr.io/example/banner@sha256:" + "0" * 64)
        with self.assertRaises(additional.Problem):
            additional.load(source(self.folder), "../banner")

    def test_the_reserved_numbers_are_free_in_the_platform(self):
        _, hosted = additional.public_taken(ROOT)
        self.assertFalse(hosted & set(additional.HOST_PORTS))

    def test_rows_are_replaced_per_add_on(self):
        one = [{"proto": "tcp", "port": 19700}]
        two = [{"proto": "udp", "port": 19701}]
        text = additional.with_rows(additional.with_rows("", "a", one), "b", two)
        self.assertEqual(text, "# addon a\ntcp 19700\n# addon b\nudp 19701\n")
        self.assertEqual(additional.with_rows(text, "a", []), "# addon b\nudp 19701\n")

    def test_the_forwarder_carries_only_this_add_on(self):
        addon = additional.load(source(self.folder), "banner")
        text = additional.forwarder_stack(addon, additional.forwarder_image(ROOT), "10.8.0.2")
        self.assertIn('RULES: "tcp:9999:10.8.0.2:19700:pp"', text)
        self.assertIn("honeypot-vps-portbridge@sha256:", text)

    def test_a_dry_run_touches_no_host(self):
        done = subprocess.run(
            [sys.executable, str(ROOT / "scripts/additional_addons.py"), "on", "banner"]
            + ["--source", str(source(self.folder)), "--dry-run"],
            capture_output=True,
            text=True,
            env={**os.environ, "PATH": "/nonexistent"},
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        for part in ("port-rows", "deploy stack=sensor-banner", "open-port", "catalogue"):
            self.assertIn(part, done.stdout)
        self.assertNotIn("firewall-cmd --reload", done.stdout)


class Guards(unittest.TestCase):
    """Both guards read the extra list beside theirs, and only theirs without it."""

    def listed(self, script: str, extra: str | None) -> str:
        text = (ROOT / "ops/firewall" / script).read_text()
        start = text.index("with_additional() {")
        helper = text[start : text.index("\n}\n", start) + 3]
        with tempfile.TemporaryDirectory() as folder:
            ports = Path(folder) / "ports.txt"
            ports.write_text("tcp 25")  # no newline at the end
            if extra is not None:
                (Path(folder) / "additional-host-ports.txt").write_text(extra)
            out = subprocess.run(
                ["sh", "-c", helper + 'cat "$(with_additional "$1" "$2")"', "sh", ports]
                + [Path(folder) / "merged"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
        return out

    def test_both(self):
        for script in ("home-swarm-host-guard.sh", "home-wg-forward.sh"):
            with self.subTest(script):
                self.assertEqual(self.listed(script, None), "tcp 25")
                both = self.listed(script, "# addon banner\ntcp 19700\n")
                self.assertIn("tcp 25\n# addon banner\ntcp 19700\n", both)


if __name__ == "__main__":
    unittest.main()
