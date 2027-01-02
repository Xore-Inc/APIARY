#!/usr/bin/env python3
"""Alarm when the sensors together send more than a set amount for some minutes.

Everything a sensor answers leaves through the upload of the line this host is
on, which the dashboard and every other service share. This watch reads, from
dockerd, how many bytes the sensors' containers have sent, compares with its last
run and opens one `sensor-upload-alarm` issue when the average since then was over
the limit in several runs in a row. It closes the issue as soon as a run is back
under it.

The issue is public, so it gives no amount and no sensor's name; both are in this
host's journal: `journalctl -u apiary-watch@sensor-upload.service`.

The amount and the number of runs are private: SENSOR_UPLOAD_MAX_MBIT (5 to 40, all
sensors together) and SENSOR_UPLOAD_RUNS (2 to 6, in a row) in
/etc/apiary/sensor-upload.conf, readable for the watch's user. Without a usable one
this host makes its own and keeps it (own_limits.py). The amount belongs above the
ceiling of ops/firewall/home-uplink-share.sh.

Usage:
  scripts/sensor-upload-watch.py [--limits FILE] [--state FILE] [--dry-run]
      [--stack-prefix sensor- --stack-prefix canarytokens]
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import own_limits

LABEL = "sensor-upload-alarm"
STACK_LABEL = "com.docker.stack.namespace"
REPO = os.environ.get("GITHUB_REPOSITORY", "")
# Two runs further apart than this say nothing about minutes: start again.
LONGEST_GAP = 1800
SHORTEST_GAP = 30
MAX_MBIT, RUNS = "SENSOR_UPLOAD_MAX_MBIT", "SENSOR_UPLOAD_RUNS"
RANGES = {MAX_MBIT: (5, 40), RUNS: (2, 6)}


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


class Docker(http.client.HTTPConnection):
    def __init__(self, path: str = "/var/run/docker.sock"):
        super().__init__("localhost", timeout=30)
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def docker(path: str) -> dict | list | None:
    """One answer of dockerd, None when the container has gone meanwhile."""
    connection = Docker()
    try:
        connection.request("GET", path)
        answer = connection.getresponse()
        body = answer.read()
    finally:
        connection.close()
    if answer.status == 404:
        return None
    if answer.status != 200:
        raise OSError(f"dockerd answered {answer.status}")
    return json.loads(body)


def sent_now(prefixes: tuple[str, ...]) -> dict[str, dict]:
    """Container id -> stack, creation time and bytes sent since its start."""
    out = {}
    for item in docker("/containers/json"):
        stack = (item.get("Labels") or {}).get(STACK_LABEL, "")
        if not stack.startswith(prefixes):
            continue
        stats = docker(f"/containers/{item['Id']}/stats?stream=false&one-shot=true")
        if stats is None:
            continue
        sent = sum(n.get("tx_bytes", 0) for n in (stats.get("networks") or {}).values())
        out[item["Id"]] = {"stack": stack, "created": item["Created"], "sent": sent}
    return out


def rates(before: dict, containers: dict, now: float) -> dict[str, float] | None:
    """Mbit/s per stack since the last run, None without a usable last run.

    A container that is new since then counts from its start; one that was there
    but is not in the last run (it was unreadable) does not count: its bytes may
    be days old. A counter that went back belongs to a restarted container."""
    seconds = now - before.get("time", 0)
    if not 0 < seconds <= LONGEST_GAP:
        return None
    out: dict[str, float] = {}
    for key, item in containers.items():
        old = before["containers"].get(key)
        if old is not None:
            sent = item["sent"] - old["sent"] if item["sent"] >= old["sent"] else item["sent"]
        elif item["created"] >= before["time"]:
            sent = item["sent"]
        else:
            continue
        out[item["stack"]] = out.get(item["stack"], 0.0) + sent * 8 / 1e6 / seconds
    return out


def gh(*args: str) -> str:
    out = subprocess.run(["gh", *args], capture_output=True, text=True)
    if out.returncode != 0:
        fail(f"gh {' '.join(args[:2])} failed: {out.stderr.strip()}")
    return out.stdout


def open_alarm_issue() -> str:
    query = '.[0].number // ""'
    return gh(
        *("issue", "list", "-R", REPO, "--state", "open", "--label", LABEL),
        *("--json", "number", "--jq", query),
    ).strip()


def report(alarm: bool) -> None:
    if not REPO:
        fail("GITHUB_REPOSITORY must be set")
    issue = open_alarm_issue()
    now = datetime.now(UTC).strftime("%FT%TZ")
    if not alarm:
        if issue:
            text = f"Recovered as of {now}: the sensors are back under the set amount."
            gh("issue", "close", issue, "-R", REPO, "--comment", text)
            print(f"closed {LABEL} issue #{issue}")
        return
    body = (
        f"At {now} the sensors together had sent more than the set amount in several "
        "runs in a row. They share the line's upload with every other service.\n\n"
        "Which one it is and how much: `journalctl -u apiary-watch@sensor-upload.service` on the "
        'homeserver. What to do: docs/OPERATIONS.md, "Sensors send too much".\n'
    )
    if issue:
        gh("issue", "comment", issue, "-R", REPO, "--body", body)
        print(f"appended to {LABEL} issue #{issue}")
        return
    subprocess.run(
        ["gh", "label", "create", LABEL, "-R", REPO, "--color", "D93F0B"]
        + ["-d", "Sensors send more than the set amount (scripts/sensor-upload-watch.py)"],
        capture_output=True,
        text=True,
    )
    title = "ops: the sensors together send more than the set amount"
    gh("issue", "create", "-R", REPO, "--title", title, "--label", LABEL, "--body", body)
    print(f"opened {LABEL} issue")


def read_state(path: Path) -> dict:
    try:
        state = json.loads(path.read_text())
        if isinstance(state["time"], int | float) and isinstance(state["containers"], dict):
            return state
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return {}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--limits",
        type=Path,
        default=Path("/etc/apiary/sensor-upload.conf"),
        help="private file with the amount and the number of runs",
    )
    ap.add_argument(
        "--stack-prefix",
        action="append",
        help="stacks that count as sensors (default: sensor- and canarytokens)",
    )
    ap.add_argument(
        "--state",
        type=Path,
        default=Path(os.environ.get("STATE_DIRECTORY", "/var/lib/apiary-watch"))
        / "sensor-upload.json",
    )
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    limits = own_limits.limits(
        RANGES, own_limits.settings(args.limits), args.state.with_name("sensor-upload.own")
    )

    try:
        containers = sent_now(tuple(args.stack_prefix or ("sensor-", "canarytokens")))
    except (OSError, ValueError, http.client.HTTPException) as e:
        fail(f"dockerd: {e}")
    if not containers:
        fail("no sensor container found -- refusing to read this as quiet")
    now = time.time()
    before = read_state(args.state)
    if 0 <= now - before.get("time", 0) < SHORTEST_GAP:
        print("the last run was a moment ago: nothing to compare yet")
        return 0
    per_stack = rates(before, containers, now)
    over = 0
    if per_stack is None:
        print("no usable last run: this one is the baseline")
    else:
        total = sum(per_stack.values())
        over = before.get("over", 0) + 1 if total > limits[MAX_MBIT] else 0
        top = sorted(per_stack.items(), key=lambda x: -x[1])[:5]
        print(
            f"{total:.2f} Mbit/s since the last run, {over} run(s) over the set amount: "
            + ", ".join(f"{name} {mbit:.2f}" for name, mbit in top)
        )
    state = {"time": now, "over": over, "containers": containers}
    temporary = args.state.with_suffix(".tmp")
    temporary.write_text(json.dumps(state))
    temporary.replace(args.state)
    if per_stack is None or 0 < over < limits[RUNS]:
        return 0
    if args.dry_run:
        print(f"dry run: {'alarm' if over else 'fine'}")
        return 0
    report(over > 0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
