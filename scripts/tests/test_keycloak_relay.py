"""The relay in front of Keycloak hands on exactly one client address."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

CONF = (Path(__file__).resolve().parents[2] / "vps/keycloak-relay/nginx.conf").read_text()


class KeycloakRelayTest(unittest.TestCase):
    def test_client_is_the_last_value_but_one_or_the_only_one(self) -> None:
        block = re.search(r"map \$http_x_forwarded_for \$client \{(.*?)\n  \}", CONF, re.S).group(1)
        patterns = re.findall(r'"~(.+?)" \$1;', block)
        self.assertEqual(len(patterns), 2)

        def client(header: str) -> str:
            hits = (re.search(p, header) for p in patterns)
            return next((m.group(1) for m in hits if m), "")

        for header, want in {
            "192.0.2.7": "192.0.2.7",
            "192.0.2.7, 198.51.100.5": "192.0.2.7",
            "203.0.113.9, 192.0.2.7, 198.51.100.5": "192.0.2.7",
            "203.0.113.9,192.0.2.7,198.51.100.5": "192.0.2.7",
            "<x>;, 192.0.2.7, 198.51.100.5": "192.0.2.7",
            "2001:db8::9, 2001:db8:1::7, 2001:db8:2::5": "2001:db8:1::7",
            "2001:db8:1::7": "2001:db8:1::7",
            "": "",
            "junk": "",
        }.items():
            self.assertEqual(client(header), want, header)

    def test_only_that_address_is_sent_and_the_rest_passes(self) -> None:
        self.assertEqual(CONF.count("proxy_set_header X-Forwarded-For"), 1)
        self.assertIn("proxy_set_header X-Forwarded-For $client;", CONF)
        self.assertIn("proxy_set_header Host $http_host;", CONF)
        self.assertNotIn("proxy_set_header X-Forwarded-Proto", CONF)
        self.assertIn("server 10.8.0.2:18080 ", CONF)
        self.assertIn("listen 8080;", CONF)

    def test_no_request_line_is_logged(self) -> None:
        self.assertIn("access_log off;", CONF)
        self.assertIn("error_log /dev/stderr crit;", CONF)


if __name__ == "__main__":
    unittest.main()
