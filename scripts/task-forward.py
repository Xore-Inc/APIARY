#!/usr/bin/env python3
"""task-forward.py HOST CONTAINER PORT: a loopback port here for a swarm task there.

A task's overlay address cannot be reached from its host, so `ssh -L` has
nothing to dial (#5003). This listens on a free 127.0.0.1 port, prints that
port, and serves every connection with one `docker exec` in CONTAINER on HOST
that connects to 127.0.0.1:PORT inside the container. The connections share one
ssh master. The container needs bash and cat, nothing else. Runs until killed.
"""

from __future__ import annotations

import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading

# The response decides when a connection ends: the request side is a
# background copy that is stopped once the server has closed its side.
BRIDGE = "exec 3<>/dev/tcp/127.0.0.1/{port} || exit 1; cat <&0 >&3 & copy=$!; cat <&3; kill $copy"


def bridge_command(container: str, port: int) -> str:
    """The remote command line for one connection."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", container):
        raise SystemExit(f"bad container name {container!r}")
    return f"docker exec -i {container} bash -c '{BRIDGE.format(port=port)}'"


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

    threading.Thread(target=upload, daemon=True).start()
    try:
        while data := downstream.read1(65536):
            client.sendall(data)
    except OSError:
        pass
    finally:
        client.close()
        process.terminate()
        process.wait()


def main(argv: list[str]) -> int:
    if len(argv) != 4 or not argv[3].isdigit():
        print(__doc__, file=sys.stderr)
        return 2
    host, container, port = argv[1], argv[2], int(argv[3])
    remote = bridge_command(container, port)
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
