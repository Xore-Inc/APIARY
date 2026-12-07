#!/usr/bin/env python3
"""parse_pafish.py -- turn pafish output into JSON, and compare two runs.

pafish (https://github.com/a0rtega/pafish, tag v0.6) produces two outputs:

* stdout: the complete report. ``[-] <group>`` opens a check group and each
  check is ``[*] <name> ... traced!`` or ``[*] <name> ... OK``. This is the
  only source that lists the passing checks, so it is the primary input.
* ``pafish.log`` (in the working directory): one ``[pafish] ...`` line per
  traced check, plus Start/End and host info. It never lists passing checks,
  so on its own it can only give the traced set (``total`` is then null).

Capture stdout with a redirect that keeps it readable; the file may be UTF-8,
CP1252 or UTF-16 (Windows PowerShell ``>`` writes UTF-16LE), all are handled.
pafish ends with ``getchar()``, so run it with stdin closed (``< NUL``).

Usage:
  parse_pafish.py parse  --stdout run.txt [--log pafish.log] [--out run.json]
  parse_pafish.py parse  --log pafish.log                    # traced only
  parse_pafish.py compare BEFORE AFTER [--format json|md]    # .json or raw .txt

Output JSON:
  {"checks": [{"group", "name", "result": "traced"|"ok"}],
   "traced_count", "total", "info": {...host lines...}, "source": "stdout|log"}
"""

import argparse
import json
import re
import sys
from pathlib import Path

# [-] lines that are host information or the footer, not check groups.
_INFO_PREFIXES = (
    "Windows version:",
    "Running in WoW64:",
    "CPU:",
    "Pafish has finished",
)
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CHECK = re.compile(r"^\[\*\]\s+(?P<name>.+?)\s+\.\.\.\s*(?P<res>traced!?|OK)\s*$")
_GROUP = re.compile(r"^\[-\]\s+(?P<text>.+?)\s*$")
_LOGLINE = re.compile(r"^\[pafish\]\s+(?P<msg>.*?)\s*$")

# Map a log message to the group pafish prints it under (log-only mode).
_LOG_GROUPS = (
    ("debugger", "Debuggers detection"),
    ("cpu vm", "CPU information based detections"),
    ("hooks", "Hooks detection"),
    ("sandboxie", "Sandboxie detection"),
    ("wine", "Wine detection"),
    ("virtualbox", "VirtualBox detection"),
    ("vmware", "VMware detection"),
    ("qemu", "Qemu detection"),
    ("bochs", "Bochs detection"),
    ("cuckoo", "Cuckoo detection"),
)
_RTT_WORDS = ("mouse", "dialog")
_LOG_NOISE = ("Start", "End", "Windows version:", "CPU:")


def read_text(path):
    raw = Path(path).read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", "replace")
    # UTF-16LE without BOM: every second byte is NUL for ASCII text.
    if len(raw) > 4 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":
        return raw.decode("utf-16-le", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def parse_stdout(text):
    checks, info, group = [], {}, None
    for line in text.splitlines():
        line = _ANSI.sub("", line).rstrip("\r")
        m = _GROUP.match(line)
        if m:
            t = m.group("text")
            if t.startswith(_INFO_PREFIXES):
                if ":" in t:
                    k, v = t.split(":", 1)
                    info[k.strip()] = v.strip()
                if t.startswith("Pafish has finished"):
                    group = None
                continue
            group = t
            continue
        m = _CHECK.match(line)
        if m and group:
            res = "traced" if m.group("res").startswith("traced") else "ok"
            checks.append({"group": group, "name": m.group("name"), "result": res})
            continue
        s = line.strip()
        if s.startswith("Hypervisor:"):
            info["Hypervisor"] = s.split(":", 1)[1].strip()
        elif s.startswith("CPU brand:"):
            info["CPU brand"] = s.split(":", 1)[1].strip()
    return checks, info


def parse_log(text):
    checks = []
    for line in text.splitlines():
        m = _LOGLINE.match(line.strip())
        if not m:
            continue
        msg = m.group("msg")
        if msg in _LOG_NOISE or msg.startswith(_LOG_NOISE[2:]):
            continue
        low = msg.lower()
        group = next((g for p, g in _LOG_GROUPS if low.startswith(p)), None)
        if group is None and low.startswith("sandbox"):
            group = (
                "Generic reverse turing tests"
                if any(w in low for w in _RTT_WORDS)
                else "Generic sandbox detection"
            )
        group = group or "unknown"
        checks.append({"group": group, "name": msg, "result": "traced"})
    return checks


def build(stdout_path=None, log_path=None):
    if not stdout_path and not log_path:
        raise ValueError("need --stdout and/or --log")
    info = {}
    if stdout_path:
        checks, info = parse_stdout(read_text(stdout_path))
        source = "stdout"
        if not checks:
            raise ValueError("no pafish check lines found in %s" % stdout_path)
        total = len(checks)
        if log_path:
            # Cross-check: every traced log line should be backed by a stdout
            # traced check. Report the delta rather than hide it.
            n_log = len(parse_log(read_text(log_path)))
            n_out = sum(1 for c in checks if c["result"] == "traced")
            info["log_traced_lines"] = n_log
            if n_log != n_out:
                info["log_vs_stdout_traced_mismatch"] = "%d log vs %d stdout" % (n_log, n_out)
    else:
        checks = parse_log(read_text(log_path))
        source = "log"
        total = None
    return {
        "checks": checks,
        "traced_count": sum(1 for c in checks if c["result"] == "traced"),
        "total": total,
        "info": info,
        "source": source,
    }


def load_result(path):
    """Load a parse JSON, or parse a raw stdout/log file directly."""
    text = read_text(path)
    try:
        data = json.loads(text)
        if isinstance(data, dict) and "checks" in data:
            return data
    except ValueError:
        pass
    if "[pafish]" in text and "[*]" not in text:
        return build(log_path=path)
    return build(stdout_path=path)


def _index(data):
    seen, out = {}, {}
    for c in data["checks"]:
        key = (c["group"], c["name"])
        n = seen.get(key, 0)
        seen[key] = n + 1
        out[key + (n,)] = c["result"]
    return out


def compare(before, after):
    b, a = _index(before), _index(after)
    fixed, regressed, still, new, gone = [], [], [], [], []
    for key in sorted(set(b) | set(a)):
        row = {"group": key[0], "name": key[1]}
        rb, ra = b.get(key), a.get(key)
        if rb is None:
            new.append(dict(row, result=ra))
        elif ra is None:
            gone.append(dict(row, result=rb))
        elif rb == "traced" and ra == "ok":
            fixed.append(row)
        elif rb == "ok" and ra == "traced":
            regressed.append(row)
        elif ra == "traced":
            still.append(row)
    return {
        "before_traced": before["traced_count"],
        "after_traced": after["traced_count"],
        "before_total": before["total"],
        "after_total": after["total"],
        "fixed": fixed,
        "regressed": regressed,
        "still_traced": still,
        "only_in_after": new,
        "only_in_before": gone,
    }


def render_md(diff):
    def fmt(n, t):
        return "%s/%s" % (n, t if t is not None else "?")

    lines = [
        "| | traced / total |",
        "|---|---|",
        "| before | %s |" % fmt(diff["before_traced"], diff["before_total"]),
        "| after | %s |" % fmt(diff["after_traced"], diff["after_total"]),
        "",
    ]
    for title, key in (
        ("Fixed (traced -> ok)", "fixed"),
        ("Regressed (ok -> traced)", "regressed"),
        ("Still traced", "still_traced"),
        ("Only in after", "only_in_after"),
        ("Only in before", "only_in_before"),
    ):
        rows = diff[key]
        lines.append("### %s (%d)" % (title, len(rows)))
        lines.extend("- [%s] %s" % (r["group"], r["name"]) for r in rows)
        lines.append("")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("parse")
    p.add_argument("--stdout")
    p.add_argument("--log")
    p.add_argument("--out")
    c = sub.add_parser("compare")
    c.add_argument("before")
    c.add_argument("after")
    c.add_argument("--format", choices=("json", "md"), default="json")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "parse":
            res = build(args.stdout, args.log)
            body = json.dumps(res, indent=2) + "\n"
            if args.out:
                Path(args.out).write_text(body)
            else:
                sys.stdout.write(body)
        else:
            diff = compare(load_result(args.before), load_result(args.after))
            sys.stdout.write(
                json.dumps(diff, indent=2) + "\n"
                if args.format == "json"
                else render_md(diff) + "\n"
            )
    except (OSError, ValueError) as e:
        sys.stderr.write("parse_pafish: %s\n" % e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
