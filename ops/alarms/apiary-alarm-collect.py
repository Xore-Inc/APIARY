#!/usr/bin/env python3
"""Turn failing public routes, failing units and silent hosts into issues (#4987, #4999).

Runs on the backup host every two minutes (apiary-alarm-collect.timer), as the
user that has the ssh aliases and a logged-in gh. It is outside both the
homeserver and the VPS, so it still speaks when one of them does not.

One issue per problem, label `ops-alarm`:
- `routes`       public routes that do not answer as expected, 3 rounds in a row
- `host:<name>`  a host whose failure list cannot be read, 5 rounds in a row
- `unit:<host>/<unit>`   3 failures in a row, or still failed after 30 minutes
- `timer:<host>/<timer>` a watched timer that is stopped or has no next run, 3 rounds in a row

An open alarm gets a comment when its content changes (at most every 30
minutes), otherwise once a day, and is closed with a comment when the problem is gone. The issues are public:
they name route labels, hosts by role and units, never a URL or a log line.

Every 15 minutes a round that worked writes the repository variable
APIARY_ALARM_HEARTBEAT; .github/workflows/alarm-heartbeat-watch.yml alarms when
it gets old (the dead-man check for this script and its host).

  apiary-alarm-collect.py [--config FILE] [--state FILE] [--dry-run]
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

LABEL = "ops-alarm"
HEARTBEAT = "APIARY_ALARM_HEARTBEAT"
HEARTBEAT_EVERY = 15 * 60
REPEAT_COMMENT = 24 * 3600
CHANGE_COMMENT = 30 * 60
ROUTE_ROUNDS = 3
HOST_ROUNDS = 5
UNIT_FAILURES = 3
UNIT_FAILED_FOR = 30 * 60
CLEAR_ROUNDS = 2
RECORDER = "/usr/local/libexec/apiary-unit-alarm"


def run(args: list[str], stdin: str | None = None, timeout: int = 60) -> str:
    try:
        out = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{args[0]} timed out") from exc
    if out.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:3])}: {out.stderr.strip()[:300]}")
    return out.stdout


# --- observations ------------------------------------------------------------


def fetch(url: str) -> tuple[int, str]:
    """(HTTP status, peer address); status 0 when there was no answer."""
    out = subprocess.run(
        ["curl", "-s", "-o", "/dev/null", "-m", "10", "-w", "%{http_code} %{remote_ip}", url],
        capture_output=True,
        text=True,
    ).stdout.split()
    return (int(out[0]) if out else 0, out[1] if len(out) > 1 else "")


def route_problem(route: dict, answer: tuple[int, str]) -> str:
    status, peer = answer
    if status and not ipaddress.ip_address(peer).is_global:
        return "answered from a private address, so the public route was not tested"
    if status in route["expect"]:
        return ""
    return f"HTTP {status}" if status else "no answer within 10 s"


def check_routes(config: dict, get=fetch) -> dict[str, str] | None:
    """label -> problem. None when this host itself is offline."""
    bad = {r["label"]: route_problem(r, get(r["url"])) for r in config["routes"]}
    bad = {label: why for label, why in bad.items() if why}
    if len(bad) == len(config["routes"]) and get(config["control"])[0] != 200:
        return None
    return bad


def read_host(alias: str) -> dict:
    command = ["sudo", "-n", RECORDER, "list"]
    if alias != "local":
        command = ["ssh", "-n", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", alias, *command]
    return json.loads(run(command, timeout=30))


# --- decisions ---------------------------------------------------------------


def streak(state: dict, key: str, bad: bool, needed: int) -> bool:
    """True while `key` is an alarm: raised after `needed` bad rounds in a row,
    lowered after CLEAR_ROUNDS good ones."""
    row = state["streaks"].setdefault(key, {"bad": 0, "good": 0, "on": False})
    row["bad"], row["good"] = (row["bad"] + 1, 0) if bad else (0, row["good"] + 1)
    if row["bad"] >= needed:
        row["on"] = True
    elif row["good"] >= CLEAR_ROUNDS:
        row["on"] = False
    on = row["on"]
    if not bad and not on and row["good"] >= CLEAR_ROUNDS:
        del state["streaks"][key]
    return on


def evaluate(state: dict, routes: dict[str, str], hosts: dict[str, dict | None], now: int) -> dict:
    """key -> {title, lines}. A host that does not answer keeps the unit alarms
    it already had: nothing is known about them, so nothing recovers."""
    alarms: dict[str, dict] = {}
    if routes:
        state["last_routes"] = routes
    if streak(state, "routes", bool(routes), ROUTE_ROUNDS):
        shown = routes or state.get("last_routes", {})
        alarms["routes"] = {
            "title": "alarm: public routes do not answer as expected",
            "lines": [f"- {label}: {why}" for label, why in sorted(shown.items())],
            "sig": sorted(shown),
        }

    seen_timers = set()
    for host, report in hosts.items():
        if streak(state, f"host:{host}", report is None, HOST_ROUNDS):
            alarms[f"host:{host}"] = {
                "title": f"alarm: {host} does not answer the alarm collector",
                "lines": [f"- `{host}`: the failure list could not be read over ssh"],
                "sig": [host],
            }
        if report is None:
            for key in state["issues"]:
                if key.startswith((f"unit:{host}/", f"timer:{host}/")):
                    alarms[key] = {"keep": True}
            seen_timers |= {k for k in state["streaks"] if k.startswith(f"timer:{host}/")}
            continue
        for rec in report["records"]:
            key = f"unit:{host}/{rec['unit']}"
            due = rec["failures"] >= UNIT_FAILURES or now - rec["first"] >= UNIT_FAILED_FOR
            if not due and key not in state["issues"]:
                continue
            since = time.strftime("%FT%TZ", time.gmtime(rec["first"]))
            # Checked again here: the record comes from another host.
            note = str(rec.get("note", ""))
            note = f", `{note}`" if re.fullmatch(r"[A-Za-z0-9 _./:-]{1,160}", note) else ""
            alarms[key] = {
                "title": f"alarm: {rec['unit']} fails on {host}",
                "lines": [
                    f"- `{rec['unit']}` on {host}: {rec['failures']} failure(s) in a row since "
                    f"{since} (result `{rec['result']}`, exit status {rec['exit']}){note}"
                ],
                "sig": [rec["result"], rec["exit"]],
            }
        for timer in report["timers_down"]:
            key = f"timer:{host}/{timer}"
            seen_timers.add(key)
            if streak(state, key, True, ROUTE_ROUNDS):
                alarms[key] = {
                    "title": f"alarm: {timer} does not run on {host}",
                    "lines": [f"- `{timer}` on {host} is stopped or has no next run"],
                    "sig": [timer],
                }
    for key in [k for k in state["streaks"] if k.startswith("timer:") and k not in seen_timers]:
        del state["streaks"][key]
    return alarms


# --- issues --------------------------------------------------------------------


class Issues:
    def __init__(self, repo: str, dry_run: bool) -> None:
        self.repo, self.dry_run = repo, dry_run

    def gh(self, *args: str, stdin: str | None = None) -> str:
        if self.dry_run and args[1] != "list":
            print("would run: gh", *args[:3])
            return ""
        return run(["gh", *args, "-R", self.repo], stdin=stdin)

    def open_alarms(self) -> dict[str, int]:
        rows = json.loads(
            self.gh(
                "issue", "list", "--label", LABEL, "--state", "open",
                "--limit", "200", "--json", "number,body",
            )
        )  # fmt: skip
        found = {}
        for row in rows:
            _, mark, rest = row["body"].partition("<!-- alarm-key: ")
            if mark:
                found[rest.split(" -->", 1)[0]] = row["number"]
        return found

    def create(self, key: str, title: str, body: str) -> int:
        self.gh(
            "label", "create", LABEL, "--force", "--color", "D93F0B",
            "--description", "Opened and closed by ops/alarms/apiary-alarm-collect.py",
        )  # fmt: skip
        body += f"\n<!-- alarm-key: {key} -->\n"
        url = self.gh(
            "issue", "create", "--title", title, "--label", LABEL, "--label", "ops",
            "--body-file", "-", stdin=body,
        )  # fmt: skip
        return int(url.strip().rsplit("/", 1)[-1]) if url else 0

    def comment(self, number: int, body: str) -> None:
        self.gh("issue", "comment", str(number), "--body-file", "-", stdin=body)

    def close(self, number: int, body: str) -> None:
        self.gh("issue", "close", str(number), "--comment", body)


def sync(state: dict, alarms: dict, issues: Issues, now: int) -> None:
    stamp = time.strftime("%FT%TZ", time.gmtime(now))
    if any(key not in state["issues"] for key in alarms):
        # Also finds alarms opened before the state file was lost.
        for key, number in issues.open_alarms().items():
            state["issues"].setdefault(key, {"number": number, "sig": None, "at": 0})
    for key, alarm in alarms.items():
        if alarm.get("keep"):
            continue
        text = "\n".join(alarm["lines"])
        row = state["issues"].get(key)
        if row is None:
            body = (
                f"{text}\n\nRaised {stamp}. What to do: `ops/alarms/README.md`. "
                "This issue closes by itself when the problem is gone.\n"
            )
            number = issues.create(key, alarm["title"], body)
            state["issues"][key] = {"number": number, "sig": alarm["sig"], "at": now}
            print(f"opened #{number}: {key}")
        elif now - row["at"] >= (CHANGE_COMMENT if row["sig"] != alarm["sig"] else REPEAT_COMMENT):
            issues.comment(row["number"], f"Still failing at {stamp}.\n\n{text}\n")
            row.update(sig=alarm["sig"], at=now)
            print(f"updated #{row['number']}: {key}")
    for key in [k for k in state["issues"] if k not in alarms]:
        number = state["issues"][key]["number"]
        issues.close(number, f"Recovered at {stamp}.")
        del state["issues"][key]
        print(f"closed #{number}: {key}")


def load_state(path: Path, issues: Issues) -> dict:
    if path.exists():
        return json.loads(path.read_text())
    known = {k: {"number": n, "sig": None, "at": 0} for k, n in issues.open_alarms().items()}
    return {"streaks": {}, "issues": known, "heartbeat": 0}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", type=Path, default=Path("/etc/apiary/alarm-collect.json"))
    ap.add_argument("--state", type=Path, default=Path("/var/lib/apiary-alarm-collect/state.json"))
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    config = json.loads(args.config.read_text())
    issues = Issues(config.get("repo", "Xore-Inc/APIARY"), args.dry_run)
    state = load_state(args.state, issues)
    now = int(time.time())

    routes = check_routes(config)
    if routes is None:
        print("this host has no uplink; nothing judged this round", file=sys.stderr)
        return 1
    hosts: dict[str, dict | None] = {}
    for name, alias in config["hosts"].items():
        try:
            hosts[name] = read_host(alias)
        except (RuntimeError, ValueError) as exc:
            print(f"{name}: {exc}", file=sys.stderr)
            hosts[name] = None

    alarms = evaluate(state, routes, hosts, now)
    try:
        sync(state, alarms, issues, now)
        if now - state["heartbeat"] >= HEARTBEAT_EVERY and not args.dry_run:
            run(["gh", "variable", "set", HEARTBEAT, "-R", issues.repo, "--body", str(now)])
            state["heartbeat"] = now
    finally:
        # Also after a failed gh call: an issue that was opened must stay known.
        if not args.dry_run:
            with tempfile.NamedTemporaryFile("w", dir=args.state.parent, delete=False) as fh:
                json.dump(state, fh, indent=1)
            Path(fh.name).replace(args.state)
    good = [name for name, report in hosts.items() if report is not None]
    print(
        f"{len(config['routes']) - len(routes)}/{len(config['routes'])} routes ok, "
        f"{len(good)}/{len(hosts)} hosts read, {len(alarms)} alarm(s)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
