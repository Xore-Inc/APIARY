#!/usr/bin/env python3
"""scripts/render-traefik-dynamic.py renders every placeholder form (#4613).

The canarytokens router's HostRegexp carries the placeholder regex-escaped
(`honeypot\\\\.example` in the YAML string). A sed render replaced only the plain
form, its check grepped only the plain form, and the live VPS router matched no
real token host for weeks. These tests render the committed file."""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
SCRIPT = ROOT / "scripts" / "render-traefik-dynamic.py"
TEMPLATE = ROOT / "vps" / "traefik" / "dynamic.yml"
spec = importlib.util.spec_from_file_location("render_traefik_dynamic", SCRIPT)
render = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render)


class RenderTest(unittest.TestCase):
    def rendered(self, domain: str = "example.org") -> dict:
        return yaml.safe_load(render.render(domain, TEMPLATE.read_text()))

    def test_the_canarytokens_regex_names_the_real_domain(self):
        rule = self.rendered()["http"]["routers"]["honeypot-canarytokens"]["rule"]
        self.assertEqual(rule, "HostRegexp(`^[a-z0-9]{25}\\.example\\.org$`)")

    def test_the_canarytokens_regex_takes_token_labels_only(self):
        # #4968: a guessed single-label subdomain is decoy traffic; only a
        # 25-character token label (the http-router's canarytokenRE) is a hit.
        rule = self.rendered()["http"]["routers"]["honeypot-canarytokens"]["rule"]
        pattern = re.compile(rule.split("`")[1])
        self.assertTrue(pattern.fullmatch("abcdefghijklmnopqrstuvw12.example.org"))
        for host in (
            "pangolin.example.org",
            "cnt1.example.org",
            "a" * 24 + ".example.org",
            "a" * 26 + ".example.org",
            "x.abcdefghijklmnopqrstuvw12.example.org",
        ):
            with self.subTest(host=host):
                self.assertIsNone(pattern.fullmatch(host))

    def test_no_placeholder_survives_outside_comments(self):
        out = render.render("example.org", TEMPLATE.read_text())
        self.assertEqual(render.leftovers(out), [])

    def test_the_template_itself_is_reported(self):
        left = render.leftovers(TEMPLATE.read_text())
        self.assertTrue(any("HostRegexp" in line for line in left))
        self.assertTrue(any("Host(`auth.honeypot.example`)" in line for line in left))

    def test_a_real_host_under_the_placeholder_name_is_not_a_leftover(self):
        # "honeypot.example.org" is the dashboard host when DOMAIN=example.org.
        self.assertEqual(render.leftovers('rule: "Host(`honeypot.example.org`)"'), [])

    def test_only_plain_hosts_change_apart_from_the_regex(self):
        out = self.rendered()
        sed = yaml.safe_load(TEMPLATE.read_text().replace("honeypot.example", "example.org"))
        routers, sed_routers = out["http"]["routers"], sed["http"]["routers"]
        differing = [name for name in routers if routers[name] != sed_routers[name]]
        self.assertEqual(differing, ["honeypot-canarytokens"])

    def test_token_hits_bypass_the_edge_cache(self):
        out = self.rendered()
        self.assertIn(
            "canary-no-store", out["http"]["routers"]["honeypot-canarytokens"]["middlewares"]
        )
        headers = out["http"]["middlewares"]["canary-no-store"]["headers"]["customResponseHeaders"]
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_apex_token_paths_go_to_canarytokens_before_the_decoy(self):
        routers = self.rendered()["http"]["routers"]
        apex = routers["honeypot-canarytokens-apex"]
        self.assertEqual(apex["service"], "honeypot-canarytokens")
        self.assertIn("Host(`example.org`)", apex["rule"])
        self.assertIn("canary-no-store", apex["middlewares"])
        # The decoy on the apex has no explicit priority, so Traefik ranks it
        # by rule length; the token router has to outrank that.
        decoy = routers["honeypot-hellpot-root"]
        self.assertNotIn("priority", decoy)
        self.assertGreater(apex["priority"], len(decoy["rule"]))

    def test_a_domain_with_a_label_or_odd_characters_is_refused(self):
        for bad in ("", "localhost", "Example.org", "example.org/x", "a b.org"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                render.render(bad, "x")

    def test_cli_check_fails_on_the_template_and_passes_on_a_render(self):
        check = [sys.executable, str(SCRIPT), "--check"]
        self.assertEqual(subprocess.run([*check, str(TEMPLATE)], capture_output=True).returncode, 1)
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "dynamic.yml"
            subprocess.run(
                [sys.executable, str(SCRIPT), "example.org", str(TEMPLATE), str(dst)],
                env={**os.environ, "SLOW_ANSWER_OWN_FILE": f"{tmp}/own"},
                check=True,
            )
            self.assertEqual(subprocess.run([*check, str(dst)], capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
