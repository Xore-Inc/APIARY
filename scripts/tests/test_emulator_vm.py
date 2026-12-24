"""The VM for the web emulator's containers (ops/emulator-vm)."""

from __future__ import annotations

import importlib.util
import os
import socket
import subprocess
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ElementTree
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT / "ops/emulator-vm"
GUEST = ROOT / "arcane/home/honeypot-tanner/tanner/sandbox/guest"

spec = importlib.util.spec_from_file_location("emulator_vm", HERE / "emulator-vm.py")
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)


class DomainTests(unittest.TestCase):
    def setUp(self) -> None:
        with mock.patch.object(vm, "host_memory_kib", return_value=64 * 1024**2):
            self.domain = ElementTree.fromstring(vm.domain_xml())  # noqa: S314 - our own text

    def test_no_network_card_and_no_shared_directory(self) -> None:
        devices = self.domain.find("devices")
        for kind in ("interface", "hostdev", "filesystem", "graphics", "channel"):
            self.assertEqual(devices.findall(kind), [], kind)

    def test_only_disk_is_read_only(self) -> None:
        disks = self.domain.findall("devices/disk")
        self.assertEqual(len(disks), 1)
        self.assertIsNotNone(disks[0].find("readonly"))

    def test_the_host_limits_memory_and_cpu(self) -> None:
        self.assertEqual(int(self.domain.find("memtune/hard_limit").text), 8 * 1024**3)
        self.assertEqual(
            self.domain.find("memtune/swap_hard_limit").text,
            self.domain.find("memtune/hard_limit").text,
        )
        self.assertEqual(int(self.domain.find("cputune/global_quota").text), 800000)


class GuestTests(unittest.TestCase):
    def test_the_engine_has_no_tcp_listener(self) -> None:
        start = (GUEST / "start").read_text()
        self.assertNotIn("tcp://", start)
        self.assertIn("--host=unix:///var/run/docker.sock", start)
        self.assertIn("VSOCK-LISTEN:%d," % vm.VSOCK_PORT, start)
        self.assertIn("EXEC:/usr/local/bin/tanner-sandbox-accept,nofork", start)

    def test_the_guest_turns_an_ordinary_port_away(self) -> None:
        script = (GUEST / "accept").read_text().replace("exec socat", "echo reached #")
        for port, code in (("700", 0), ("1023", 0), ("1024", 1), ("60000", 1)):
            result = subprocess.run(
                ["sh", "-c", script], env={"SOCAT_PEERPORT": port}, capture_output=True
            )
            self.assertEqual(result.returncode, code, port)
        self.assertEqual(
            subprocess.run(["/bin/sh", "-c", script], env={}, capture_output=True).returncode, 1
        )


class PinTests(unittest.TestCase):
    def test_the_pin_in_the_repo_is_a_digest(self) -> None:
        with mock.patch.object(vm, "IMAGE_FILE", HERE / "image.txt"):
            self.assertRegex(vm.image_reference(), r"tanner-sandbox@sha256:[0-9a-f]{64}$")

    def test_a_reference_without_a_digest_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pin = Path(tmp) / "image.txt"
            pin.write_text("# comment\nghcr.io/example/image:main\n")
            with mock.patch.object(vm, "IMAGE_FILE", pin):
                with self.assertRaises(SystemExit):
                    vm.image_reference()
            pin.write_text("# comment\nghcr.io/example/image@sha256:" + "a" * 64)
            with mock.patch.object(vm, "IMAGE_FILE", pin):
                self.assertTrue(vm.image_reference().endswith("a" * 64))


class SocketTests(unittest.TestCase):
    def test_only_the_analysis_user_may_open_the_socket(self) -> None:
        unit = (HERE / "units/apiary-emulator-relay.socket").read_text()
        for line in ("SocketUser=65534", "SocketMode=0600"):
            self.assertIn(line, unit.splitlines())
        self.assertIn(
            f"ListenStream={vm.SOCKET}\n",
            unit,
        )
        tmpfiles = (HERE / "apiary-emulator.tmpfiles.conf").read_text()
        self.assertIn(f"d {os.path.dirname(vm.SOCKET)} 0750 root 65534", tmpfiles)
        self.assertIn("d /run/apiary-emulator 0700 root root", tmpfiles)

    def test_relay_passes_both_directions_and_the_end(self) -> None:
        client, inside = socket.socketpair()
        guest, engine = socket.socketpair()
        slots = threading.Semaphore(0)
        with mock.patch.object(vm, "vsock", return_value=guest):
            thread = threading.Thread(target=vm.serve, args=(inside, slots))
            thread.start()
            client.sendall(b"question")
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(engine.recv(100), b"question")
            self.assertEqual(engine.recv(100), b"")
            engine.sendall(b"answer")
            engine.close()
            self.assertEqual(client.recv(100), b"answer")
            self.assertEqual(client.recv(100), b"")
            thread.join(5)
        client.close()
        self.assertFalse(thread.is_alive())
        self.assertTrue(slots.acquire(blocking=False))


class CheckTests(unittest.TestCase):
    def setUp(self) -> None:
        state = mock.patch.object(vm, "output", return_value="exited")
        self.state = state.start()
        self.addCleanup(state.stop)

    def test_a_start_under_way_is_not_interrupted(self) -> None:
        self.state.return_value = "start"
        with (
            mock.patch.object(vm, "container_runs") as container,
            mock.patch.object(vm, "run") as run,
        ):
            vm.check()
        container.assert_not_called()
        run.assert_not_called()

    def test_third_failure_in_a_row_restarts_the_vm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.dict(os.environ, {"STATE_DIRECTORY": tmp}),
                mock.patch.object(vm, "container_runs", side_effect=OSError("down")),
                mock.patch.object(vm, "domain_running", return_value=True) as running,
                mock.patch.object(vm, "run") as run,
            ):
                for expected in (0, 0, 1, 1, 1, 2):
                    with self.assertRaises(SystemExit):
                        vm.check()
                    self.assertEqual(run.call_count, expected)
                running.return_value = False
                with self.assertRaises(SystemExit):
                    vm.check()
                self.assertEqual(run.call_count, 3)

    def test_old_boot_files_fail_the_check_without_a_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.dict(os.environ, {"STATE_DIRECTORY": tmp}),
                mock.patch.object(vm, "container_runs", return_value=True),
                mock.patch.object(vm, "up_to_date", side_effect=[True, False]),
                mock.patch.object(vm, "run") as run,
            ):
                vm.check()
                with self.assertRaises(SystemExit):
                    vm.check()
                run.assert_not_called()

    def test_a_failed_build_starts_the_previous_boot_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(vm, "ROOT", Path(tmp)),
                mock.patch.object(vm, "build", side_effect=OSError("no image")),
                mock.patch.object(vm, "domain_running", return_value=True),
                mock.patch.object(vm, "vsock") as vsock,
            ):
                vsock.return_value.__enter__.return_value.recv.return_value = b"HTTP/1.0 200 OK"
                with self.assertRaises(OSError):
                    vm.start()
                (Path(tmp) / "built.json").write_text("{}")
                vm.start()


if __name__ == "__main__":
    unittest.main()
