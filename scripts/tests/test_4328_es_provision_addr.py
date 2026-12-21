#!/usr/bin/env python3
"""scripts/es-security-provision.py picks a shim address the host can reach (#4328).

The provisioner used to take the first address `docker inspect` listed, which is
the Swarm overlay `apiary-es` (alphabetical order) and unreachable from the
host's root namespace. No docker or cluster needed: the network settings are the
shape `docker inspect` printed on the homeserver."""

from __future__ import annotations

import importlib.util
import os
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "es_security_provision", ROOT / "scripts" / "es-security-provision.py"
)
prov = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prov)

# The live shape: overlay first (alphabetical), then the two bridges.
LIVE = {
    "apiary-es": {"IPAddress": "10.200.101.115"},
    "apiary-es-clients": {"IPAddress": "172.16.45.6"},
    "honeypot-llm-data": {"IPAddress": "172.16.4.2"},
}


class Candidates(unittest.TestCase):
    def test_the_clients_bridge_comes_first_and_the_overlay_last(self):
        self.assertEqual(
            prov.shim_candidates(LIVE),
            [
                ("apiary-es-clients", "172.16.45.6"),
                ("honeypot-llm-data", "172.16.4.2"),
                ("apiary-es", "10.200.101.115"),
            ],
        )

    def test_a_network_without_an_address_is_skipped(self):
        nets = {
            "apiary-es-clients": {"IPAddress": ""},
            "honeypot-llm-data": {"IPAddress": "172.16.4.2"},
        }
        self.assertEqual(prov.shim_candidates(nets), [("honeypot-llm-data", "172.16.4.2")])

    def test_an_unknown_network_sorts_after_the_known_bridges_and_before_the_overlay(self):
        nets = {**LIVE, "zzz-new": {"IPAddress": "172.16.9.9"}}
        self.assertEqual(
            [n for n, _ in prov.shim_candidates(nets)],
            ["apiary-es-clients", "honeypot-llm-data", "zzz-new", "apiary-es"],
        )


class Pick(unittest.TestCase):
    def test_the_first_reachable_candidate_wins_and_unreachable_ones_are_skipped(self):
        dialled = []

        def connect(addr):
            dialled.append(addr)
            if addr[0] == "172.16.45.6":
                raise TimeoutError("timed out")

        cands = prov.shim_candidates(LIVE)
        self.assertEqual(prov.pick_address(cands, connect), ("172.16.4.2", 9243))
        self.assertEqual(dialled, [("172.16.45.6", 9243), ("172.16.4.2", 9243)])

    def test_the_failure_names_every_address_that_was_dialled(self):
        def connect(addr):
            raise TimeoutError("timed out")

        with self.assertRaises(SystemExit) as ctx:
            prov.pick_address(prov.shim_candidates(LIVE), connect)
        msg = str(ctx.exception)
        for network, ip in prov.shim_candidates(LIVE):
            self.assertIn(f"{network} {ip}:9243", msg)
        self.assertIn("ES_PROVISION_ADDR", msg)

    def test_no_address_at_all_is_a_clear_error(self):
        with self.assertRaises(SystemExit) as ctx:
            prov.pick_address([])
        self.assertIn("no address", str(ctx.exception))


class Address(unittest.TestCase):
    def test_the_override_is_used_verbatim_without_dialling(self):
        with (
            mock.patch.dict(os.environ, {"ES_PROVISION_ADDR": "172.16.45.6:9243"}),
            mock.patch.object(
                prov.subprocess, "run", side_effect=AssertionError("docker must not run")
            ),
        ):
            self.assertEqual(prov.shim_address(), ("172.16.45.6", 9243))

    def test_docker_inspect_json_is_parsed_and_the_reachable_bridge_chosen(self):
        import json

        out = mock.Mock(stdout=json.dumps(LIVE))
        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(prov.subprocess, "run", return_value=out),
            mock.patch.object(prov.socket, "create_connection") as conn,
        ):
            os.environ.pop("ES_PROVISION_ADDR", None)
            self.assertEqual(prov.shim_address(), ("172.16.45.6", 9243))
            conn.assert_called_once_with(("172.16.45.6", 9243), timeout=prov.CONNECT_TIMEOUT)


class OverlayFallbackTest(unittest.TestCase):
    """#4892: with the shim retired, the tool re-runs itself on apiary-es."""

    def test_overlay_command(self):
        argv = prov.overlay_command(Path("/repo/ops/elasticsearch/security.json"), ["--check"])
        self.assertEqual(argv[:2], ["docker", "run"])
        self.assertEqual(argv[argv.index("--network") + 1], "apiary-es")
        self.assertIn("ES_PROVISION_ADDR=elasticsearch:9200", argv)
        self.assertIn(f"type=bind,source={prov.USERS_DIR},target={prov.USERS_DIR}", argv)
        self.assertIn(f"type=bind,source={prov.CLIENTS_DIR},target={prov.CLIENTS_DIR}", argv)
        self.assertIn(f"type=bind,source={prov.CA},target={prov.CA},readonly", argv)
        self.assertIn("@sha256:", prov.OVERLAY_IMAGE)
        self.assertEqual(argv[-3:], ["--config", "/w/security.json", "--check"])
        self.assertFalse(any("pass" in a.lower() and "=" in a and "DIR" not in a for a in argv))

    def test_main_reexecs_when_the_shim_is_down(self):
        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(prov, "shim_running", return_value=False),
            mock.patch.object(prov, "shim_address") as addr,
            mock.patch.object(prov.subprocess, "run", return_value=mock.Mock(returncode=0)) as run,
            mock.patch.object(prov.os, "geteuid", return_value=0),
            mock.patch.object(prov.Path, "mkdir"),
        ):
            os.environ.pop("ES_PROVISION_ADDR", None)
            self.assertEqual(prov.main(["--check"]), 0)
            addr.assert_not_called()
            self.assertEqual(run.call_args.args[0][-1], "--check")


if __name__ == "__main__":
    unittest.main()
