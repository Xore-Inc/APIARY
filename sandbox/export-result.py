#!/usr/bin/env python3
"""Create a bounded JSON summary from untrusted powered-off guest output."""

import argparse
import collections
import json
import re
import subprocess
import zipfile
from datetime import UTC, datetime
from pathlib import Path

MAX_TEXT = 32768
MAX_LINES = 200
MAX_BUNDLE_FILE = 1024 * 1024
MAX_BUNDLE_TOTAL = 8 * 1024 * 1024
BUNDLE_FILES = (
    "report.json",
    "stdout.txt",
    "stderr.txt",
    "runner.log",
    "processes-before.txt",
    "processes-after.txt",
    "sockets-before.txt",
    "sockets-after.txt",
    "files-created-or-changed.tsv",
    "kernel.txt",
    "classification.json",
    "classification-error.txt",
    "pe-forensics.json",
    "pe-forensics-error.txt",
    "exiftool.txt",
    "pe-objdump.txt",
    "authenticode.txt",
    "strings-ascii.txt",
    "strings-utf16le.txt",
    "console.log",
    "qemu.log",
    "domain-state.txt",
    "qemu-status.txt",
    "tcpdump.log",
    "guest-tcpdump.log",
    # #87: run-linux-sample.sh's offline zeek pass over network.pcap. Local
    # site policy's default log set -- not every one exists for every
    # sample (e.g. no ssl.log without any TLS traffic), Path.is_file()
    # below already skips whichever ones a given run didn't produce.
    "zeek_logs/conn.log",
    "zeek_logs/dns.log",
    "zeek_logs/http.log",
    "zeek_logs/ssl.log",
    "zeek_logs/files.log",
    "zeek_logs/weird.log",
    "zeek_logs/notice.log",
    # #4369: the run's Suricata pass (sandbox/ids/sbx_ids.py).
    "ids/suricata.log",
    "ids/facts.json",
    "ids-follow.log",
)


def text(path: Path, limit=MAX_TEXT):
    try:
        return path.read_bytes()[:limit].decode("utf-8", "replace")
    except OSError:
        return ""


def lines(path: Path, limit=MAX_LINES):
    return text(path, 131072).splitlines()[:limit]


def json_object(path: Path, limit=131072):
    try:
        value = json.loads(text(path, limit))
        return value if isinstance(value, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def hash_value(path: Path):
    return text(path, 256).split(" ", 1)[0].strip().lower()


def diagnostics_path(output: Path):
    if output.name.endswith(".json.new"):
        return output.with_name(output.name[:-9] + ".diagnostics.zip.new")
    if output.name.endswith(".json"):
        return output.with_name(output.name[:-5] + ".diagnostics.zip")
    return output.with_name(output.name + ".diagnostics.zip")


def write_diagnostics_bundle(result: Path, output: Path):
    total = 0
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in BUNDLE_FILES:
            path = result / name
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                data = path.read_bytes()[:MAX_BUNDLE_FILE]
            except OSError:
                continue
            if total + len(data) > MAX_BUNDLE_TOTAL:
                break
            archive.writestr(name, data)
            total += len(data)
    output.chmod(0o640)


def pe_forensics(path: Path):
    try:
        raw = json.loads(text(path, 524288))
    except (json.JSONDecodeError, OSError):
        return {}
    if not isinstance(raw, dict) or not raw.get("detected"):
        return {}

    def bounded(value, limit=256):
        return str(value)[:limit]

    sections = []
    for item in raw.get("sections", [])[:96]:
        if isinstance(item, dict):
            sections.append(
                {
                    "name": bounded(item.get("name", ""), 32),
                    "virtual_address": int(item.get("virtual_address", 0)),
                    "virtual_size": int(item.get("virtual_size", 0)),
                    "raw_size": int(item.get("raw_size", 0)),
                    "entropy": float(item.get("entropy", 0)),
                    "characteristics": bounded(item.get("characteristics", ""), 16),
                }
            )
    imports = []
    for item in raw.get("imports", [])[:128]:
        if isinstance(item, dict):
            imports.append(
                {
                    "dll": bounded(item.get("dll", "")),
                    "symbols": [bounded(name) for name in item.get("symbols", [])[:256]],
                }
            )
    suspicious = {}
    if isinstance(raw.get("suspicious_imports"), dict):
        for group, names in list(raw["suspicious_imports"].items())[:32]:
            suspicious[bounded(group, 64)] = [bounded(name) for name in names[:64]]
    return {
        "detected": True,
        "machine": bounded(raw.get("machine", ""), 16),
        "pe_type": bounded(raw.get("pe_type", ""), 16),
        "compile_timestamp": bounded(raw.get("compile_timestamp", ""), 64),
        "entry_point": int(raw.get("entry_point", 0)),
        "image_base": int(raw.get("image_base", 0)),
        "subsystem": int(raw.get("subsystem", 0)),
        "dll": bool(raw.get("dll", False)),
        "imphash": bounded(raw.get("imphash", ""), 64),
        "signature_present": bool(raw.get("signature_present", False)),
        "sections": sections,
        "imports": imports,
        "exports": [bounded(name) for name in raw.get("exports", [])[:512]],
        "suspicious_imports": suspicious,
        "warnings": [bounded(item, 512) for item in raw.get("warnings", [])[:50]],
        "truncated": bool(raw.get("truncated", False)),
    }


def parse_time(value):
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def pcap_summary(path: Path):
    summary = {"packets": 0, "bytes": 0, "protocols": {}, "events": [], "attempts": []}
    try:
        summary["bytes"] = path.stat().st_size
        completed = subprocess.run(
            ["tcpdump", "-nn", "-tttt", "-c", "5000", "-r", str(path)],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        events = completed.stdout.splitlines()
        summary["packets"] = len(events)
        summary["events"] = events[:200]
        protocols = collections.Counter()
        for line in events:
            if " ARP," in line:
                protocols["ARP"] += 1
            elif " IP6 " in line:
                protocols["IPv6"] += 1
            elif " ICMP" in line:
                protocols["ICMP"] += 1
            elif " UDP," in line:
                protocols["UDP"] += 1
            elif " Flags [" in line:
                protocols["TCP"] += 1
            elif " IP " in line:
                protocols["IPv4"] += 1
            else:
                protocols["other"] += 1
        summary["protocols"] = dict(protocols)
    except (OSError, subprocess.SubprocessError):
        pass
    return summary


def connections(path: Path, guest_ip: str = "198.18.0.2", limit: int = 200):
    """#4182: per destination (proto, ip:port) the packets the guest sent, from
    the host capture; the dashboard's flow table reads them."""
    counts = collections.Counter()
    try:
        completed = subprocess.run(
            ["tcpdump", "-nn", "-q", "-c", "50000", "-r", str(path), "src", "host", guest_ip],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    for line in completed.stdout.splitlines():
        m = re.search(r" IP (\S+) > (\S+): (tcp|UDP|udp)", line)
        if not m:
            continue
        dst = m.group(2).rstrip(":")
        host, _, port = dst.rpartition(".")
        if not host:
            continue
        proto = "tcp" if m.group(3) == "tcp" else "udp"
        counts[(proto, f"{host}:{port}")] += 1
    return [
        {"proto": proto, "dst": dst, "packets": n} for (proto, dst), n in counts.most_common(limit)
    ]


RE_EXEC = re.compile(
    r'^(\d\d:\d\d:\d\d\.\d+) execve(?:at)?\((?:[^,]*, )?"((?:[^"\\]|\\.)*)", \[(.*?)\](?:, 0x[0-9a-f]+| /\*)[^=]*= 0\s*$'
)
RE_SPAWN = re.compile(r"^\S+ (clone3?|fork|vfork)\((.*)\)\s+= (\d+)")
RE_SPAWN_START = re.compile(r"^\S+ (clone3?|fork|vfork)\((.*)<unfinished \.\.\.>")
RE_SPAWN_END = re.compile(r"^\S+ <\.\.\. (clone3?|fork|vfork) resumed>(.*)\)\s+= (\d+)")
RE_ARG = re.compile(r'"((?:[^"\\]|\\.)*)"')
# #4568: a traced task's end ("+++ exited with 0 +++", "+++ killed by SIGKILL +++").
RE_END = re.compile(r"^(\d\d:\d\d:\d\d\.\d+) \+\+\+ (?:exited|killed)")


def _tod(text: str) -> float:
    hours, minutes, seconds = text.split(":")
    return int(hours) * 3600 + int(minutes) * 60 + float(seconds)


def guest_clock(mark: str, first_local: str):
    """#4568: strace -tt stamps are the guest's local time of day. The guest
    runner's payload mark (UTC, payload-started-at.txt) is taken just before
    strace starts, so its first stamp is the same moment: their difference,
    rounded to a quarter hour, is the guest's UTC offset. Returns a function
    from a local time of day to a UTC ISO stamp; None without a usable mark."""
    try:
        when = datetime.fromisoformat(mark.replace("Z", "+00:00"))
        mark_tod = when.hour * 3600 + when.minute * 60 + when.second + when.microsecond / 1e6
        offset = _tod(first_local) - mark_tod
    except (ValueError, AttributeError):
        return None
    if offset > 14 * 3600:
        offset -= 86400
    elif offset < -12 * 3600:
        offset += 86400
    offset = round(offset / 900) * 900
    local_midnight = (when.timestamp() + offset) // 86400 * 86400

    def to_utc(local: str) -> str:
        try:
            epoch = local_midnight + _tod(local) - offset
        except ValueError:
            return local
        if epoch < when.timestamp() - 3600:
            epoch += 86400  # past the guest's midnight
        return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    return to_utc


def process_tree(
    trace_dir: Path,
    day: str,
    user: str,
    max_files: int = 4000,
    max_lines: int = 40000,
    mark: str = "",
):
    """#4182: the sample's process tree from its strace -ff files (one file per
    traced task): who started whom (clone/fork return values, threads left
    out) and what each process ran (its last successful execve). With the
    payload mark (#4568) the stamps are converted from the guest's local time
    to UTC; without it they are the host's day plus the guest's time."""
    parents, execs, threads, ended = {}, {}, set(), {}
    files = sorted(trace_dir.glob("strace.*"), key=lambda f: f.name)[:max_files]
    for trace in files:
        try:
            pid = int(trace.name.rsplit(".", 1)[1])
        except ValueError:
            continue
        pending = ""
        try:
            with trace.open(encoding="utf-8", errors="replace") as handle:
                for n, line in enumerate(handle):
                    if n >= max_lines:
                        break
                    if " +++ " in line[:40]:
                        m = RE_END.match(line)
                        if m:
                            ended[pid] = m.group(1)
                        continue
                    if " execve" in line:
                        m = RE_EXEC.match(line)
                        if m:
                            args = [
                                a.encode().decode("unicode_escape", "replace")
                                for a in RE_ARG.findall(m.group(3))
                            ][:40]
                            first = execs.get(pid, {}).get("started")
                            execs[pid] = {
                                "image": m.group(2)[:512],
                                "command_line": " ".join(args)[:1024],
                                "started": first or m.group(1),
                            }
                    elif "clone" in line or "fork" in line:
                        # strace splits a call another task interrupted into
                        # "<unfinished ...>" and "<... resumed>" lines.
                        start = RE_SPAWN_START.match(line)
                        if start:
                            pending = start.group(2)
                            continue
                        m = RE_SPAWN.match(line)
                        end = None if m else RE_SPAWN_END.match(line)
                        if end:
                            m, flags = end, pending + end.group(2)
                        elif m:
                            flags = m.group(2)
                        if m:
                            child = int(m.group(3))
                            if "CLONE_THREAD" in flags:
                                threads.add(child)
                            # A thread's own children hang off the thread's
                            # task; the walk below goes up through it.
                            parents.setdefault(child, pid)
        except OSError:
            continue
    tree = []
    for pid, ex in execs.items():
        if pid in threads:
            continue
        ppid = parents.get(pid, 0)
        seen = {pid}
        # Up through threads and forked children that never exec'd, to the
        # process whose program started it.
        while (
            ppid and (ppid not in execs or ppid in threads) and ppid in parents and ppid not in seen
        ):
            seen.add(ppid)
            ppid = parents[ppid]
        if ppid in threads:
            ppid = 0
        tree.append(
            {
                "pid": pid,
                "ppid": ppid,
                "image": ex["image"],
                "command_line": ex["command_line"],
                "user": user,
                "integrity": "",
                "started_at": f"{day}T{ex['started']}Z" if day else ex["started"],
                # #4568: when the task ended (the lifetime bar, apiary-dashboard#612 item 12).
                "ended_at": (f"{day}T{ended[pid]}Z" if day else ended[pid]) if pid in ended else "",
                "parent_image": execs.get(ppid, {}).get("image", ""),
                # Everything strace saw is the sample's own tree (#4400's origin).
                "origin": "sample",
            }
        )
    starts = [ex["started"] for ex in execs.values() if ex.get("started")]
    to_utc = guest_clock(mark, min(starts)) if mark and starts else None
    if to_utc:
        for p in tree:
            p["started_at"] = to_utc(p["started_at"].split("T")[-1].rstrip("Z"))
            if p["ended_at"]:
                p["ended_at"] = to_utc(p["ended_at"].split("T")[-1].rstrip("Z"))
    tree.sort(key=lambda p: (p["started_at"], p["pid"]))
    return tree[:500]


ANDROID_TOOLING = {
    "ps",
    "sh",
    "screencap",
    "logcat",
    "monkey",
    "com.android.commands.monkey",
    "sha256sum",
    "find",
    "stat",
    "head",
    "cat",
    "dumpsys",
    "pm",
    "am",
    "settings",
    "toybox",
    "ip",
    "grep",
}


def _ps_rows(path: Path) -> dict:
    """`ps -A -o PID,PPID,USER,NAME[,ARGS]` as {pid: (ppid, user, name, args)}."""
    rows = {}
    for line in lines(path, 5000):
        parts = line.split(None, 4)
        if len(parts) < 4 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        args = parts[4].strip() if len(parts) > 4 else ""
        rows[int(parts[0])] = (int(parts[1]), parts[2][:64], parts[3][:256], args[:1024])
    return rows


def android_process_tree(result: Path, package: str, limit: int = 500):
    """#4568: the Android guest's process tree from the runner's process lists
    (one every few seconds, android/ps-NNN.txt, taken at android/ps-times.tsv):
    each process that was not running before the install, when it was first and
    last seen, and its origin: the app's own processes (its user) are the
    sample, the runner's adb tooling is tooling, the rest is the system."""
    times = []
    for line in lines(result / "android" / "ps-times.tsv", 2000):
        parts = line.split("\t")
        if len(parts) == 2 and parts[0].isdigit():
            try:
                times.append((parts[0], float(parts[1])))
            except ValueError:
                continue
    if not times:
        return []
    baseline = set(_ps_rows(result / "processes-before.txt"))
    seen: dict = {}
    last_rows: dict = {}
    app_users = set()
    for shot, at in times:
        rows = _ps_rows(result / "android" / f"ps-{shot}.txt")
        if not rows:
            continue
        for pid, row in rows.items():
            if package and (row[2] == package or row[2].startswith(package + ":")):
                app_users.add(row[1])
            if pid in baseline:
                continue
            if pid not in seen:
                seen[pid] = {"row": row, "first": at, "gone": None}
            elif seen[pid]["gone"] is None:
                # A new app process is "<pre-initialized>" until it is renamed.
                seen[pid]["row"] = row
        for pid, item in seen.items():
            if item["gone"] is None and pid in last_rows and pid not in rows:
                item["gone"] = at
        last_rows = rows

    def stamp(epoch):
        return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ") if epoch else ""

    tree = []
    for pid, item in seen.items():
        ppid, user, name, args = item["row"]
        base = name.rsplit("/", 1)[-1]
        origin = (
            "sample"
            if user in app_users
            else "tooling"
            if base in ANDROID_TOOLING or user == "shell"
            else "system"
        )
        tree.append(
            {
                "pid": pid,
                "ppid": ppid,
                "image": (args.split(" ", 1)[0] if args else name)[:512],
                "command_line": (args or name)[:1024],
                "user": user,
                "integrity": "",
                "started_at": stamp(item["first"]),
                "ended_at": stamp(item["gone"]),
                "parent_image": seen.get(ppid, {}).get("row", (0, "", "", ""))[2],
                "origin": origin,
            }
        )
    tree.sort(key=lambda p: (p["origin"] != "sample", p["started_at"], p["pid"]))
    return sorted(tree[:limit], key=lambda p: (p["started_at"], p["pid"]))


def payload_started_at(result: Path, tree: list) -> str:
    """#4568 (apiary-dashboard#612 item 7): when the sample was launched, the t0 of
    every offset: the runner's own mark, else the sample's first process."""
    mark = text(result / "payload-started-at.txt", 64).strip()
    if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z", mark):
        return mark
    starts = [p["started_at"] for p in tree if p.get("origin") == "sample" and p.get("started_at")]
    return min(starts) if starts else ""


def files_written(changed: list, limit: int = 300, process: str = ""):
    """#4182: the files the run created or changed (path, size, mtime) for the
    dashboard's Files panel; browser caches and the result folder left out."""
    noise = (
        "/.cache/",
        "/var/lib/honeypot-result",
        "/.mozilla/firefox/",
        "/.config/mozilla/",
        "/.config/google-chrome/",
        "/.config/libreoffice/",
        "/proc/",
        "/tmp/.X11-unix",  # noqa: S108 - noise path filter, not a file
    )
    out = []
    for row in changed:
        parts = row.split("\t")
        if len(parts) < 3 or any(n in parts[0] for n in noise):
            continue
        try:
            at = datetime.fromtimestamp(float(parts[2]), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OverflowError, OSError):
            at = ""
        out.append({"path": parts[0][:1024], "process": process, "at": at, "op": "written"})
        if len(out) >= limit:
            break
    return out


def dns_pcap_summary(path: Path):
    summary = {"queries": [], "events": []}
    try:
        completed = subprocess.run(
            ["tcpdump", "-nn", "-vvv", "-c", "5000", "-r", str(path), "port", "53"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        for line in completed.stdout.splitlines()[:1000]:
            event = line[:2048]
            summary["events"].append(event)
            match = re.search(r"\b(?:A|AAAA|CNAME|MX|NS|PTR|SOA|SRV|TXT)\?\s+([^\s]+)", line)
            if match:
                name = match.group(1).rstrip(".")[:253]
                if name and name not in summary["queries"]:
                    summary["queries"].append(name)
    except (OSError, subprocess.SubprocessError):
        pass
    summary["queries"] = summary["queries"][:500]
    return summary


# --- IOC extraction (#1689) -------------------------------------------------
#
# The Windows orchestrator has distilled IOCs out of its runs since #482
# (sandbox/windows/orchestrate/extract_iocs.py), and the dashboard's
# floss/sandbox cross-referencing is written against that shape. The Linux
# exporter never produced them, so `sandbox.iocs` and
# `network_summary.remote_ips` were absent from every document this pipeline
# wrote -- 0 of 11 in the live index -- which left that correlation with one
# side permanently empty.
#
# The patterns are a port of extract_iocs.py's RE_IP/RE_URL/RE_DOMAIN/
# RE_UNC/PRIVATE. They are duplicated rather than imported because the two
# exporters ship in different units -- the Linux one must not grow a
# dependency on the Windows orchestrator's tree just for five regexes.
#
# Duplication is exactly how the two drift apart, and drift here is silent:
# a value spelled the same way by both pipelines has to be recognised as the
# same IOC, or the cross-pipeline join in #1689 quietly stops matching
# without anything failing. test_export_result_iocs.py imports both modules
# and asserts they extract identically, so the copies are pinned together by
# a test rather than by a comment asking the next reader to be careful.
RE_IOC_IP = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
RE_IOC_URL = re.compile(r"https?://[^\s'\"<>)\]]+", re.IGNORECASE)
RE_IOC_DOMAIN = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
RE_IOC_UNC = re.compile(r"\\\\[a-zA-Z0-9_.-]+\\[^\s\\\"'<>|*?]+(?:\\[^\s\\\"'<>|*?]+)*")
RE_IOC_PRIVATE = re.compile(
    r"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|169\.254\.|0\.|"
    r"2(?:2[4-9]|3[0-9]|4[0-9]|5[0-5])\.)"
)
MAX_IOCS = 500


def _ioc_scan(strings):
    """extract_iocs.py's parse_sample_binary(), over already-extracted strings.

    run-linux-sample.sh writes strings-ascii.txt/strings-utf16le.txt during
    the run, so unlike the Windows path there is no need to re-read the
    sample binary -- which this pipeline does not retain anyway (only
    sample.sha256 survives).
    """
    found = {"remote_ips": set(), "dns_domains": set(), "download_urls": set(), "unc_paths": set()}
    for value in strings:
        for ip in RE_IOC_IP.findall(value):
            if not RE_IOC_PRIVATE.match(ip):
                found["remote_ips"].add(ip)
        for url in RE_IOC_URL.findall(value):
            found["download_urls"].add(url)
        for domain in RE_IOC_DOMAIN.findall(value):
            found["dns_domains"].add(domain)
        for unc in RE_IOC_UNC.findall(value):
            found["unc_paths"].add(unc)
    return {key: sorted(value)[:MAX_IOCS] for key, value in found.items()}


def zeek_records(path: Path, limit=5000):
    """Zeek's JSON-lines logs. A malformed line is skipped, not fatal -- this
    parses untrusted-guest-derived output."""
    out = []
    for line in lines(path, limit):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            record = json.loads(line)
        except (ValueError, TypeError):
            continue
        if isinstance(record, dict):
            out.append(record)
    return out


def dynamic_iocs(result: Path, dns_queries):
    """What the run actually contacted, as opposed to what the sample merely
    contains. zeek's conn.log is preferred over the raw tcpdump lines because
    it already resolves each connection's responder and marks whether it was
    local (`local_resp`), so link-local and host-side chatter does not get
    reported as a remote destination.
    """
    ips, domains, urls = set(), set(), set()
    for record in zeek_records(result / "zeek_logs" / "conn.log"):
        host = str(record.get("id.resp_h") or "")
        # local_resp is zeek's own judgement against its site network
        # definition; the private-range check catches the rest. IPv6
        # link-local (fe80::, ff02::) never matches RE_IOC_IP at all, which
        # is why isolated runs yield nothing here rather than noise.
        if not host or record.get("local_resp") is True:
            continue
        if RE_IOC_IP.fullmatch(host) and not RE_IOC_PRIVATE.match(host):
            ips.add(host)
    for record in zeek_records(result / "zeek_logs" / "dns.log"):
        query = str(record.get("query") or "").rstrip(".")[:253]
        if query and RE_IOC_DOMAIN.fullmatch(query):
            domains.add(query)
    for record in zeek_records(result / "zeek_logs" / "http.log"):
        host = str(record.get("host") or "").strip()
        uri = str(record.get("uri") or "")
        if host:
            urls.add(f"http://{host}{uri}"[:2048])
            if RE_IOC_DOMAIN.fullmatch(host):
                domains.add(host)
    # The DNS names tcpdump already recovered count as observed too; zeek
    # only sees what its own pass parsed, and dns_pcap_summary runs over both
    # the host and guest captures.
    for query in dns_queries:
        if RE_IOC_DOMAIN.fullmatch(str(query)):
            domains.add(str(query))
    return {
        "remote_ips": sorted(ips)[:MAX_IOCS],
        "dns_domains": sorted(domains)[:MAX_IOCS],
        "download_urls": sorted(urls)[:MAX_IOCS],
    }


def build_iocs(result: Path, dns_queries):
    """extract_iocs.py's `summary` block, same key names, so a consumer does
    not have to know which sandbox produced the document."""
    static = _ioc_scan(
        lines(result / "strings-ascii.txt", 20000) + lines(result / "strings-utf16le.txt", 20000)
    )
    dynamic = dynamic_iocs(result, dns_queries)
    static_ips = set(static["remote_ips"])
    static_domains = set(static["dns_domains"])
    static_urls = set(static["download_urls"])
    seen_ips = set(dynamic["remote_ips"])
    seen_domains = set(dynamic["dns_domains"])
    seen_urls = set(dynamic["download_urls"])
    return {
        "remote_ips": dynamic["remote_ips"],
        "dns_domains": dynamic["dns_domains"],
        "download_urls": dynamic["download_urls"],
        "static_remote_ips": static["remote_ips"],
        "static_dns_domains": static["dns_domains"],
        "static_download_urls": static["download_urls"],
        "static_unc_paths": static["unc_paths"],
        # The interesting column: a capability the sample carries that this
        # run never exercised -- an unmet trigger, a short window, or simply
        # an isolated run with no network at all (the default here).
        "static_only_remote_ips": sorted(static_ips - seen_ips)[:MAX_IOCS],
        "static_only_dns_domains": sorted(static_domains - seen_domains)[:MAX_IOCS],
        "static_only_download_urls": sorted(static_urls - seen_urls)[:MAX_IOCS],
        # Both sides agreed: the sample contains it AND the run reached it.
        # The strongest signal this correlation produces, and what
        # /investigate/ip/{ip}'s "confirmed malicious" badge reads (#1689).
        "confirmed_remote_ips": sorted(static_ips & seen_ips)[:MAX_IOCS],
    }


MAX_MITM_FLOWS = 300
MAX_PREVIEW_B64 = 2732  # 2 KiB of body, base64


def recording_summary(result: Path):
    """#4220: the screen recording's facts (recorder.py's sidecar). The video is
    copied next to this export as <job>.screen.webm by worker.sh and served from
    there; nothing of it goes into this JSON."""
    facts = json_object(result / "screen.meta")
    if not facts or not facts.get("file"):
        return None
    keep = (
        "bytes",
        "frames",
        "fps",
        "seconds",
        "max_bytes",
        "truncated",
        "stopped_by",
        "content_type",
        "expires_at",
        "started_at",
        "run_id",
    )
    out = {key: facts.get(key) for key in keep}
    out["file"] = f"{result.name}.screen.webm"
    return out


def action_log(path: Path, limit: int = 500):
    """#4338: the run's analyst and automation actions (live_control.py), for
    the report's Actions list. JSON lines; only known fields kept."""
    out = []
    for line in lines(path, limit * 2):
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and isinstance(entry.get("action"), str):
            out.append(
                {k: entry[k] for k in ("seq", "t", "actor", "by", "action", "detail") if k in entry}
            )
        if len(out) >= limit:
            break
    return out


def monitor_summary(path: Path):
    """#4338: what the live guest monitor saw (counts only; the events stayed
    in the live feed and in the guest's own monitor-events.jsonl)."""
    counts = {}
    try:
        with path.open("rb") as handle:  # bounded read, never the whole file (#4209)
            data = handle.read(8 * 1024 * 1024).decode("utf-8", "replace")
    except OSError:
        return None
    for line in data.splitlines():
        try:
            kind = json.loads(line).get("k")
        except (ValueError, AttributeError):
            continue
        if isinstance(kind, str):
            counts[kind] = counts.get(kind, 0) + 1
    return counts or None


def netgw_summary(result: Path, report: dict, run_options):
    """The network mode this run used and what came of it (#4102 phase 3): the
    mode, the egress verdict, the guard counters and, when TLS was intercepted,
    the decoded HTTP flows with every header. Flows are capped and their body
    previews cut so the document stays small; the full capture and key log are
    separate downloads."""
    mode = str(report.get("network_mode", "isolated"))[:16]
    options = run_options if isinstance(run_options, dict) else {}
    out = {
        "mode": mode,
        "tls_intercept": bool(options.get("tls_intercept", False)),
        "tor_exit_country": str(options.get("tor_exit_country", "any"))[:3],
        "egress": {"verdict": "", "summary": {}},
        "guard": {},
        "mitm": None,
    }
    egress = report.get("egress") if isinstance(report.get("egress"), dict) else {}
    out["egress"]["summary"] = {
        k: egress.get(k) for k in ("packets", "off_bridge_packets", "filter") if k in egress
    }
    netgw = result / "netgw"
    verdict = json_object(netgw / "egress-verdict.json") if netgw.is_dir() else {}
    if verdict:
        out["egress"]["summary"].update(
            {
                k: verdict.get(k)
                for k in (
                    "expectation",
                    "destinations",
                    "top_destinations",
                    "tcp_dst_ports",
                    "unmatched",
                    "tor_relays_contacted",
                )
                if k in verdict
            }
        )
        if verdict.get("match"):
            out["egress"]["verdict"] = (
                f"matches the {mode} mode: {verdict.get('packets', 0)} packets, {verdict.get('destinations', 0)} destinations"
            )
        else:
            out["egress"]["verdict"] = "VIOLATION: " + "; ".join(verdict.get("reasons", [])[:4])
    elif egress.get("off_bridge_packets") == 0:
        out["egress"]["verdict"] = f"no egress: 0 packets left the sandbox bridge ({mode} mode)"
    elif egress:
        out["egress"]["verdict"] = f"{egress.get('off_bridge_packets')} packets seen off the bridge"
    counters = json_object(netgw / "guard-counters.json") if netgw.is_dir() else {}
    if counters:
        out["guard"] = {
            "gateway_drops": counters.get("gateway_drops", {}),
            "host_guard_drops": counters.get("host_guard_drops", {}),
            "killed": bool(counters.get("killed")),
        }
    flows_file = netgw / "mitm" / "flows.jsonl"
    if flows_file.exists():
        flows = []
        total = 0
        for line in flows_file.read_bytes()[:8_000_000].decode("utf-8", "replace").splitlines():
            try:
                flow = json.loads(line)
            except ValueError:
                continue
            total += 1
            if len(flows) >= MAX_MITM_FLOWS:
                continue
            for key in ("request_body", "response_body"):
                body = flow.get(key)
                if isinstance(body, dict) and len(body.get("preview_b64", "")) > MAX_PREVIEW_B64:
                    body["preview_b64"] = body["preview_b64"][:MAX_PREVIEW_B64]
                    body["truncated"] = True
            flows.append(flow)
        keys = netgw / "mitm" / "sslkeys.log"
        job = report.get("job", result.name)
        out["mitm"] = {
            "flow_count": total,
            "flows": flows,
            "ssl_keys": {"file": f"{job}.sslkeys.log", "bytes": keys.stat().st_size}
            if keys.exists() and keys.stat().st_size
            else None,
        }
    return out


def ids_summary(result: Path):
    """#4369: the run's Suricata record (sandbox/ids/sbx_ids.py): engine, the
    ruleset release that produced the alerts, how it ran, every alert as
    Suricata wrote it; the runner adds how long starting it took."""
    record = json_object(result / "ids" / "summary.json", 16 * 1024 * 1024)
    if not record:
        return None
    overhead = text(result / "ids-start-overhead-ms.txt", 32).strip()
    if overhead.isdigit():
        record["start_overhead_ms"] = int(overhead)
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--request", required=True)
    parser.add_argument("--result", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    request = json.loads(Path(args.request).read_text(encoding="utf-8"))
    # #4102: the options the run was asked for, and what the guest applied.
    # Hide source drops the capture's name and source from the export.
    run_options = (
        request.get("run_options") if isinstance(request.get("run_options"), dict) else None
    )
    hide_source = bool(run_options and run_options.get("hide_source"))
    result = Path(args.result).resolve(strict=True)
    root = Path("/var/lib/honeypot-sandbox/results").resolve(strict=True)
    if result.parent != root:
        raise SystemExit("result path escaped sandbox results root")
    report = json.loads((result / "report.json").read_text(encoding="utf-8"))

    calls = collections.Counter()
    network_syscalls = []
    for trace in sorted((result / "trace").glob("strace.*"))[:64]:
        for line in lines(trace, 20000):
            match = re.search(r"\s([A-Za-z_][A-Za-z0-9_]*)\(", line)
            if match:
                calls[match.group(1)] += 1
                if match.group(1) in ("connect", "sendto", "sendmsg") and (
                    "sa_family=AF_INET," in line or "sa_family=AF_INET6," in line
                ):
                    network_syscalls.append(line[:1024])

    changed = lines(result / "files-created-or-changed.tsv")
    network = pcap_summary(result / "network.pcap")
    guest_network = pcap_summary(result / "guest-network.pcap")
    network["guest_packets"] = guest_network["packets"]
    network["guest_pcap_bytes"] = guest_network["bytes"]
    network["guest_protocols"] = guest_network["protocols"]
    network["guest_events"] = guest_network["events"]
    host_dns = dns_pcap_summary(result / "network.pcap")
    guest_dns = dns_pcap_summary(result / "guest-network.pcap")
    dns_queries = list(dict.fromkeys(host_dns["queries"] + guest_dns["queries"]))[:500]
    dns_events = (
        host_dns["events"]
        if len(host_dns["events"]) >= len(guest_dns["events"])
        else guest_dns["events"]
    )
    network["dns_queries"] = dns_queries
    network["dns_events"] = dns_events
    network["attempts"] = network_syscalls[:100]
    iocs = build_iocs(result, dns_queries)
    # #1689: also surfaced on network_summary, which is where the dashboard's
    # per-IP correlation looks for what a run actually contacted.
    network["remote_ips"] = iocs["remote_ips"]
    windows = pe_forensics(result / "pe-forensics.json")
    classification = json_object(result / "classification.json")
    if windows:
        windows["execution_mode"] = text(result / "execution-mode.txt", 64).strip()
        windows["authenticode"] = text(result / "authenticode.txt", 8192)
        windows["ascii_strings"] = lines(result / "strings-ascii.txt", 300)
        windows["utf16_strings"] = lines(result / "strings-utf16le.txt", 300)
    started_at = (
        text(result / "host-started-at.txt", 128).strip()
        or text(result / "started-at.txt", 128).strip()
    )
    completed_at = report.get("completed_at", "")
    started, completed = parse_time(started_at), parse_time(completed_at)
    duration_seconds = (
        max(0, round((completed - started).total_seconds(), 3)) if started and completed else 0
    )
    exit_status = str(report.get("exit_status", "unknown"))
    # The guest's 120 s `timeout` is the sample's execution window, not an
    # analysis failure: a bot never exits on its own, so reaching the window
    # (124 TERM, 137 KILL after the grace period) is the normal end of a
    # complete detonation (#4041). Only the host deadline, or a guest that
    # never produced a result, means the analysis itself did not finish
    # (docs/sandbox/README.md).
    sample_window_reached = exit_status in ("124", "137")
    timeout_reason = "host deadline" if (result / "host-timeout.txt").exists() else ""
    guest_started = (result / "started-at.txt").exists()
    run_status = "failed" if timeout_reason or not guest_started else "completed"
    failure_reason = ""
    if timeout_reason == "host deadline" and not guest_started:
        failure_reason = (
            "The virtual machine did not reach the guest analysis service before the host deadline."
        )
    elif timeout_reason:
        failure_reason = f"Analysis exceeded the {timeout_reason}."
    elif not guest_started:
        failure_reason = "The guest analysis service did not produce a result."

    techniques = []
    technique_ids = set()

    def technique(identifier, name, evidence):
        if identifier not in technique_ids:
            technique_ids.add(identifier)
            techniques.append({"id": identifier, "name": name, "evidence": evidence[:256]})

    changed_text = "\n".join(changed).lower()
    if "authorized_keys" in changed_text:
        technique("T1098.004", "SSH Authorized Keys", "authorized_keys changed")
    if "/etc/cron" in changed_text or "systemd/system" in changed_text:
        technique("T1053.003", "Cron", "scheduled task or service path changed")
    if calls["execve"] or calls["execveat"]:
        technique("T1059", "Command and Scripting Interpreter", "execve/execveat observed")
    if network_syscalls and dns_queries:
        technique(
            "T1071.004", "DNS", "DNS capture accompanied by a payload-attributed network syscall"
        )
    if calls["chmod"] or calls["fchmod"] or calls["fchmodat"]:
        technique(
            "T1222.002", "Linux File Permissions Modification", "chmod-family syscall observed"
        )
    if calls["unlink"] or calls["unlinkat"]:
        technique("T1070.004", "File Deletion", "unlink-family syscall observed")
    suspicious_imports = windows.get("suspicious_imports", {}) if windows else {}
    if suspicious_imports.get("process injection"):
        technique("T1055", "Process Injection", "PE imports process-injection APIs")
    if suspicious_imports.get("process execution"):
        technique("T1106", "Native API", "PE imports process-execution APIs")
    if suspicious_imports.get("network transfer"):
        technique("T1105", "Ingress Tool Transfer", "PE imports network-transfer APIs")
    if suspicious_imports.get("registry modification"):
        technique("T1112", "Modify Registry", "PE imports registry-modification APIs")
    if suspicious_imports.get("credential access"):
        technique("T1003", "OS Credential Dumping", "PE imports credential-access APIs")
    if suspicious_imports.get("anti-analysis"):
        technique("T1497", "Virtualization/Sandbox Evasion", "PE imports anti-analysis APIs")

    risk_score = 5
    risk_score += min(20, len(changed) // 5)
    risk_score += 15 if network_syscalls else 0
    risk_score += 25 if any(item["id"] in ("T1098.004", "T1053.003") for item in techniques) else 0
    risk_score += (
        20 if any(calls[name] for name in ("setuid", "setgid", "mount", "ptrace", "bpf")) else 0
    )
    risk_score += min(25, 5 * len(suspicious_imports))
    risk_score += 10 if dns_queries and network_syscalls else 0
    risk_score += 15 if timeout_reason or sample_window_reached else 0
    risk_score = min(100, risk_score)
    risk_level = (
        "critical"
        if risk_score >= 75
        else "high"
        if risk_score >= 50
        else "medium"
        if risk_score >= 25
        else "low"
    )
    if not guest_started:
        risk_score = 0
        risk_level = "unrated"

    payload = {
        "version": 2,
        "job": report.get("job", result.name),
        "sha256": request["sha256"],
        "capture_name": "" if hide_source else request.get("capture_name", ""),
        "source": "" if hide_source else request.get("source", ""),
        "run_options": None
        if run_options is None
        else {
            "requested": run_options,
            "applied": json_object(result / "applied-run-options.json") or None,
            "hide_source": hide_source,
        },
        "requested_at": request.get("requested_at", ""),
        # APIARY#4582: the workbench run this result was made for, at the top
        # level as the Windows export has it, so the backend binds the result
        # to that run only.
        "run_id": str((run_options or {}).get("run_id") or "")[:128],
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_seconds": duration_seconds,
        "exit_status": exit_status,
        "run_status": run_status,
        "guest_started": guest_started,
        "failure_reason": failure_reason,
        "timeout_reason": timeout_reason,
        "sample_window_reached": sample_window_reached,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "network": str(report.get("network_mode", "isolated"))[:16],
        "netgw": netgw_summary(result, report, run_options),
        "recording": recording_summary(result),
        "actions": action_log(result / "actions.jsonl"),
        "live_monitor": monitor_summary(result / "monitor-events.jsonl"),
        "fake_internet": str(report.get("fake_internet", "none"))[:32],
        "file_type": text(result / "file-type.txt", 2048).strip(),
        "platform": text(result / "platform.txt", 128).strip(),
        "analysis_path": text(result / "analysis-path.txt", 512).strip(),
        "execution_mode": text(result / "execution-mode.txt", 128).strip(),
        "classification": {
            "code": str(classification.get("code", ""))[:64],
            "label": str(classification.get("label", ""))[:128],
            "platform": str(classification.get("platform", ""))[:64],
            "category": str(classification.get("category", ""))[:64],
            "analysis_path": str(classification.get("analysis_path", ""))[:512],
            "dynamic": bool(classification.get("dynamic", False)),
        },
        "hashes": {
            "md5": hash_value(result / "sample.md5"),
            "sha1": hash_value(result / "sample.sha1"),
            "sha256": hash_value(result / "sample.sha256"),
        },
        "stdout": text(result / "stdout.txt"),
        "stderr": text(result / "stderr.txt"),
        "runner_log": text(result / "runner.log", 8192),
        "changed_files": changed,
        "sockets_before": lines(result / "sockets-before.txt", 100),
        "sockets_after": lines(result / "sockets-after.txt", 100),
        "top_syscalls": [{"name": name, "count": count} for name, count in calls.most_common(30)],
        "network_summary": network,
        "iocs": iocs,
        "windows_forensics": windows,
        "artifacts": {
            "kernel": text(result / "kernel.txt", 4096),
            "exiftool": text(result / "exiftool.txt", 32768),
            "pe_objdump": text(result / "pe-objdump.txt", 65536),
            "processes_before": lines(result / "processes-before.txt", 250),
            "processes_after": lines(result / "processes-after.txt", 250),
            "host_tcpdump_log": text(result / "tcpdump.log", 8192),
            "guest_tcpdump_log": text(result / "guest-tcpdump.log", 8192),
            "classification_error": text(result / "classification-error.txt", 4096),
            "pe_forensics_error": text(result / "pe-forensics-error.txt", 4096),
            "console_log": text(result / "console.log", 32768),
            "qemu_log": text(result / "qemu.log", 32768),
            "domain_state": text(result / "domain-state.txt", 4096),
            "qemu_status": text(result / "qemu-status.txt", 4096),
            "host_phase": text(result / "host-phase.txt", 256).strip(),
            # #4041: what the guest asked INetSim (DNS names, HTTP requests).
            "inetsim_service_log": text(result / "inetsim" / "service.log", 32768),
        },
        "techniques": techniques,
        "truncated": True,
    }
    # #4182: the desktop guest's evidence in the shape the dashboard already
    # reads for the Windows runner: guest image, process tree, files, flows.
    applied = (json_object(result / "applied-run-options.json") or {}).get("applied") or {}
    payload["guest_image"] = str(report.get("guest_image", ""))[:64]
    day = (started_at or "")[:10]
    package = text(result / "android" / "package.txt", 256).strip()
    mark = text(result / "payload-started-at.txt", 64).strip()
    if payload["guest_image"] == "android14":
        tree = android_process_tree(result, package)
    else:
        tree = process_tree(
            result / "trace",
            day,
            str(applied.get("user") or applied.get("desktop_user") or ""),
            mark=mark,
        )
    if tree:
        payload["process_tree"] = tree
    payload["payload_started_at"] = payload_started_at(result, tree)
    written = files_written(changed, process=package)
    if written:
        payload["files_written"] = written
    payload["network_summary"]["connections"] = connections(result / "network.pcap")
    ids = ids_summary(result)
    if ids:
        payload["ids"] = ids
    # #5273: what a size limit cut from this run's evidence.
    cut = report.get("evidence_cut")
    if isinstance(cut, list) and cut:
        payload["evidence_cut"] = [str(item)[:200] for item in cut[:50]]
    target_url = text(result / "target-url.txt", 4096).strip()
    if target_url:
        payload["target"] = {
            "kind": "url",
            "url": target_url,
            "browser": str(applied.get("browser", ""))[:32],
        }
    interaction = json_object(result / "interaction-summary.json")
    if interaction:
        payload["interaction"] = interaction
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    output.chmod(0o640)
    write_diagnostics_bundle(result, diagnostics_path(output))


if __name__ == "__main__":
    main()
