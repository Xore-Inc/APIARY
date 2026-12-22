#!/usr/bin/env python3
"""task-forward.py HOST SERVICE PORT: a loopback port here for a swarm service there.

A task's overlay address cannot be reached from its host, so `ssh -L` has
nothing to dial (#5003). This listens on a free 127.0.0.1 port, prints that
port, and serves every connection with one `docker exec` on HOST that connects
to 127.0.0.1:PORT inside the container of SERVICE's running task. The task is
looked up for each connection, so a deploy in between ends the open connections
only; a new one waits up to 90 s for the next task. The connections share one
ssh master. The container needs bash and cat, nothing else. Runs until killed.
"""

from __future__ import annotations

import contextlib
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading

# One copy per direction; the first that ends takes the other one with it. The
# server may keep an answered connection open, so a client that has gone must
# end the remote side too, or its session stays and sshd refuses the eleventh.
BRIDGE = (
    "exec 3<>/dev/tcp/127.0.0.1/{port} || exit 1; "
    "cat <&0 >&3 & up=$!; cat <&3 & down=$!; wait -n; kill $up $down 2>/dev/null"
)


# Waits for the service's running task; the stack's update order is stop-first.
TASK = (
    "for _ in $(seq 45); do "
    "task=$(docker ps -q --filter label=com.docker.swarm.service.name={service} "
    "--filter status=running | head -n 1); "
    '[ -n "$task" ] && break; sleep 2; done; '
)


def bridge_command(service: str, port: int) -> str:
    """The remote command line for one connection."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", service):
        raise SystemExit(f"bad service name {service!r}")
    bridge = BRIDGE.format(port=port)
    return TASK.format(service=service) + f"exec docker exec -i \"$task\" bash -c '{bridge}'"


def pump(client: socket.socket, command: list[str]) -> None:
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    upstream, downstream = process.stdin, process.stdout
    if upstream is None or downstream is None:
        raise RuntimeError("no pipes to the remote command")

    def upload() -> None:
        try:
            while data := client.recv(65536):
                upstream.write(data)
                upstream.flush()
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                upstream.close()

    threading.Thread(target=upload, daemon=True).start()
    try:
        while data := downstream.read1(65536):
            client.sendall(data)
    except OSError:
        pass
    finally:
        # close() alone leaves the connection open while upload() reads from it.
        with contextlib.suppress(OSError):
            client.shutdown(socket.SHUT_RDWR)
        client.close()
        process.terminate()
        process.wait()


def main(argv: list[str]) -> int:
    if len(argv) != 4 or not argv[3].isdigit():
        print(__doc__, file=sys.stderr)
        return 2
    host, service, port = argv[1], argv[2], int(argv[3])
    remote = bridge_command(service, port)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    with tempfile.TemporaryDirectory() as control:
        ssh = ["ssh", "-o", "BatchMode=yes", "-o", f"ControlPath={control}/s"]
        # The master is a child of this process and ends with it.
        master = subprocess.Popen([*ssh, "-o", "ControlMaster=yes", "-N", host])
        try:
            with socket.create_server(("127.0.0.1", 0)) as server:
                print(server.getsockname()[1], flush=True)
                while True:
                    client, _ = server.accept()
                    command = [*ssh, "-o", "ControlMaster=no", host, remote]
                    threading.Thread(target=pump, args=(client, command), daemon=True).start()
        finally:
            master.terminate()
            master.wait()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
