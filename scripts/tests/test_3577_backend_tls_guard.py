"""#3577: home-backend-tls-guard.sh lets only named peers open the backend's
mutual-TLS listeners, and backend-tls-ca.sh issues what the backend expects.

The guard runs in DOCKER-USER (published ports are DNATed, so firewalld INPUT
zones never see them, #3593). Run against a fake iptables that logs its
arguments. The CA test runs the real openssl in a temporary directory.
"""

import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "ops/firewall/home-backend-tls-guard.sh"
EXAMPLE = ROOT / "ops/firewall/hosts/homeserver-backend-tls-peers.example"
CA = ROOT / "ops/backend-tls/backend-tls-ca.sh"

FAKE = textwrap.dedent(
    """\
    #!/bin/sh
    # -n -L CHAIN: the chain does not exist yet; -C: rule not present.
    [ "$2" = -n ] && [ "$3" = -L ] && exit 1
    [ "$2" = -C ] && exit 1
    printf '%s\\n' "$*" >> "$FAKE_LOG"
    """
)


class GuardTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        fake = self.dir / "iptables"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        self.log = self.dir / "iptables.log"
        self.env = dict(
            os.environ,
            PATH=f"{self.dir}:{os.environ['PATH']}",
            FAKE_LOG=str(self.log),
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_guard(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["sh", str(GUARD), *args], env=self.env, capture_output=True, text=True
        )

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_apply_lets_only_the_listed_peer_through(self) -> None:
        r = self.run_guard("apply", str(EXAMPLE))
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        self.assertIn("-w -N APIARY-BACKEND-TLS", calls)
        for port in ("18481", "18482"):
            allow = (
                f"-w -A APIARY-BACKEND-TLS -i ens9f1 -s 192.0.2.2/32 -m conntrack "
                f"--ctstate NEW --ctproto 6 --ctorigdstport {port} -j RETURN"
            )
            drop = (
                f"-w -A APIARY-BACKEND-TLS -m conntrack --ctstate NEW --ctproto 6 "
                f"--ctorigdstport {port} -m conntrack --ctstate DNAT -j DROP"
            )
            self.assertIn(allow, calls)
            self.assertIn(drop, calls)
            # The peer's RETURN comes before the port's DROP.
            self.assertLess(calls.index(allow), calls.index(drop))
        # Hooked in first, after the chain is complete.
        self.assertEqual(calls[-1], "-w -I DOCKER-USER 1 -j APIARY-BACKEND-TLS")
        self.assertTrue(any("--comment" in c for c in calls[-2:]))

    def test_bad_rows_are_refused_before_any_rule(self) -> None:
        for body in (
            "port 99999\n",
            "port 18481\npeer ens9f1 192.0.2.2\n",
            "port 18481\npeer ens9f1 any/0;x\n",
            "peer ens9f1 192.0.2.2/32\n",
            "allow everything\n",
        ):
            peers = self.dir / "peers.txt"
            peers.write_text(body)
            r = self.run_guard("apply", str(peers))
            self.assertEqual(r.returncode, 2, body)
            self.assertEqual(self.calls(), [], body)

    def test_rollback_removes_the_hook_and_chain(self) -> None:
        r = self.run_guard("rollback")
        self.assertEqual(r.returncode, 0, r.stderr)


@unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
class CaTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.env = dict(
            os.environ,
            CA_DIR=str(self.dir / "ca"),
            SERVER_DIR=str(self.dir / "srv"),
            SERVER_UID="",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def ca(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["sh", str(CA), *args], env=self.env, capture_output=True, text=True)

    def text(self, path: Path) -> str:
        return subprocess.run(
            ["openssl", "x509", "-in", str(path), "-noout", "-text"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout

    def test_issue_and_revoke(self) -> None:
        self.assertEqual(self.ca("init").returncode, 0)
        # A second init never replaces the CA.
        self.assertEqual(self.ca("init").returncode, 1)
        self.assertEqual((self.dir / "ca/ca.key").stat().st_mode & 0o777, 0o600)

        r = self.ca("server", "backend-api", "IP:192.0.2.1", "DNS:backend.test")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("PRIVATE", r.stdout + r.stderr)
        server = self.text(self.dir / "srv/backend-api.crt")
        self.assertIn("TLS Web Server Authentication", server)
        self.assertNotIn("TLS Web Client Authentication", server)
        self.assertIn("IP Address:192.0.2.1, DNS:backend.test", server)
        key = self.dir / "srv/backend-api.key"
        self.assertEqual(key.stat().st_mode & 0o777, 0o400)
        self.assertTrue((self.dir / "srv/client-ca.crt").exists())

        r = self.ca("client", "precision-test")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("PRIVATE", r.stdout + r.stderr)
        issued = self.dir / "ca/issued/precision-test"
        client = self.text(issued / "client.crt")
        self.assertIn("TLS Web Client Authentication", client)
        self.assertNotIn("TLS Web Server Authentication", client)
        self.assertIn("CN=dashboard:precision-test", client)
        self.assertEqual((issued / "client.key").stat().st_mode & 0o777, 0o600)

        serial = (
            subprocess.run(
                ["openssl", "x509", "-in", str(issued / "client.crt"), "-noout", "-serial"],
                capture_output=True,
                text=True,
                check=True,
            )
            .stdout.strip()
            .split("=")[1]
        )
        r = self.ca("revoke", serial)
        self.assertEqual(r.returncode, 0, r.stderr)
        crl = subprocess.run(
            ["openssl", "crl", "-in", str(self.dir / "srv/client-ca.crl"), "-noout", "-text"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertIn(serial.upper(), crl.upper())
        status = self.ca("status").stdout
        self.assertIn(f"R {serial}", status)

    def test_bad_names_and_sans_are_refused(self) -> None:
        self.assertEqual(self.ca("init").returncode, 0)
        self.assertEqual(self.ca("server", "Bad Name", "IP:192.0.2.1").returncode, 2)
        self.assertEqual(self.ca("server", "api", "192.0.2.1").returncode, 2)
        self.assertEqual(self.ca("client", "../x").returncode, 2)
        self.assertEqual(self.ca("revoke", "zz").returncode, 2)


if __name__ == "__main__":
    unittest.main()
