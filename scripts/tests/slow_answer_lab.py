"""Run by test_slow_answer_limits.py inside a network namespace of its own: an
endless answer on a limited port (7001) and on another one (7002), measured at
the interface's queue and at a client. Prints megabits per second as JSON."""

import json
import re
import socket
import subprocess
import threading
import time

SECONDS = 6


def serve(port):
    listener = socket.create_server(("127.0.0.1", port), backlog=256)

    def answer(c):
        try:
            while True:
                c.sendall(b"x" * 65536)
        except OSError:
            pass

    while True:
        c, _ = listener.accept()
        threading.Thread(target=answer, args=(c,), daemon=True).start()


def read(port, until, most=None):
    total = 0
    while time.time() < until:
        got = 0
        with socket.create_connection(("127.0.0.1", port), 5) as c:
            c.settimeout(1)
            try:
                while time.time() < until and (most is None or got < most):
                    data = c.recv(65536)
                    got += len(data)
            except OSError:
                pass
        total += got
    return total


def through_class():
    text = subprocess.run(
        ["tc", "-s", "class", "show", "dev", "lo"], capture_output=True, text=True, check=True
    ).stdout
    return int(re.search(r"class htb 1:10 .*?Sent (\d+) bytes", text, re.S)[1])


def crowd(most):
    """Megabits per second the class let through while 50 clients read."""
    until = time.time() + SECONDS
    clients = [threading.Thread(target=read, args=(7001, until, most)) for _ in range(50)]
    before, start = through_class(), time.time()
    for c in clients:
        c.start()
    time.sleep(SECONDS - 0.5)
    return (through_class() - before) * 8 / 1e6 / (time.time() - start), clients


for port in (7001, 7002):
    threading.Thread(target=serve, args=(port,), daemon=True).start()
time.sleep(0.3)
many, clients = crowd(None)
for c in clients:
    c.join()
beside = []
side = threading.Thread(target=lambda: beside.append(read(7002, time.time() + 2)))
side.start()
reconnecting, clients = crowd(20000)
side.join()
print(
    json.dumps(
        {"many": many, "reconnecting": reconnecting, "other_port_meanwhile": beside[0] * 8 / 2e6}
    )
)
