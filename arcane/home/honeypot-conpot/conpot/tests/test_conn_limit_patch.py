#!/usr/bin/env python3
"""Test conpot/conn_limit_patch.py.

The patch is applied to a fixture with the same accept loop as conpot's
asyncio_serve.py after proxy_patch.py, and the patched loop is then run for
real on a loopback port: the per-source limit, the release of a slot and the
longest life of a connection.

Usage: conpot/tests/test_conn_limit_patch.py
"""

import asyncio
import importlib.util
import os
import socket
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent.parent / "conn_limit_patch.py"
SPEC = importlib.util.spec_from_file_location("conn_limit_patch", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

FIXTURE = """import asyncio
import logging
import socket


def _conpot_proxy_dispatch(handler_obj, conn, peer):
    return handler_obj.handle(conn, peer)


logger = logging.getLogger(__name__)


async def serve(listen_sock, handler_obj):
    loop = asyncio.get_running_loop()

    async def _run_handler(conn: socket.socket, peer) -> None:
        conn.setblocking(True)
        try:
            await loop.run_in_executor(
                None, _conpot_proxy_dispatch, handler_obj, conn, peer
            )
        except Exception:
            logger.exception("handler crashed")
        finally:
            try:
                conn.close()
            except Exception:
                pass

    tasks = set()
    while True:
        conn, peer = await loop.sock_accept(listen_sock)
        tasks.add(asyncio.create_task(_run_handler(conn, peer)))
"""


class Echo:
    def handle(self, conn, peer):
        while data := conn.recv(16):
            conn.sendall(data)


def patched_namespace(env):
    old = {key: os.environ.get(key) for key in env}
    os.environ.update(env)
    try:
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "asyncio_serve.py"
            target.write_text(FIXTURE)
            MODULE.apply_patch(target)
            namespace = {"__name__": "patched"}
            exec(compile(target.read_text(), str(target), "exec"), namespace)
            return namespace
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


async def echo(reader, writer):
    """What the server answers to one ping, or b"" if it dropped the connection."""
    try:
        writer.write(b"ping")
        await writer.drain()
        return await asyncio.wait_for(reader.read(16), 2)
    except ConnectionError:
        return b""


class ApplyPatchTest(unittest.TestCase):
    def test_applies_once(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "asyncio_serve.py"
            target.write_text(FIXTURE)
            self.assertIn("bounded", MODULE.apply_patch(target))
            self.assertIn("already patched", MODULE.apply_patch(target))

    def test_refuses_to_patch_an_unknown_loop(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "asyncio_serve.py"
            target.write_text(FIXTURE.replace("_conpot_proxy_dispatch, handler_obj", "handler_obj"))
            with self.assertRaises(SystemExit):
                MODULE.apply_patch(target)


class BoundsTest(unittest.TestCase):
    def run_server(self, env, scenario):
        namespace = patched_namespace(env)

        async def main():
            listen = socket.socket()
            listen.bind(("127.0.0.1", 0))
            listen.listen(16)
            listen.setblocking(False)
            server = asyncio.create_task(namespace["serve"](listen, Echo()))
            writers = []

            async def connect():
                reader, writer = await asyncio.open_connection(*listen.getsockname())
                writers.append(writer)
                return reader, writer

            try:
                await scenario(connect)
            finally:
                for writer in writers:
                    writer.close()
                await asyncio.sleep(0.2)
                server.cancel()
                listen.close()

        asyncio.run(main())

    def test_one_source_gets_only_its_share_and_a_slot_comes_back(self):
        async def scenario(connect):
            first = await connect()
            second = await connect()
            self.assertEqual(await echo(*first), b"ping")
            self.assertEqual(await echo(*second), b"ping")
            self.assertEqual(await echo(*await connect()), b"")
            first[1].close()
            await asyncio.sleep(0.2)
            self.assertEqual(await echo(*await connect()), b"ping")

        self.run_server({"CONPOT_CONN_PER_SOURCE": "2"}, scenario)

    def test_a_connection_is_ended_after_its_longest_life(self):
        async def scenario(connect):
            reader, writer = await connect()
            self.assertEqual(await echo(reader, writer), b"ping")
            self.assertEqual(await asyncio.wait_for(reader.read(16), 3), b"")

        self.run_server({"CONPOT_CONN_LIFETIME": "0.5"}, scenario)


if __name__ == "__main__":
    unittest.main()
