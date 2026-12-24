#!/usr/bin/env python3
"""Suricata for the sandbox runs (#4369): live alerts while the guest runs, the
full alert record for the report, and the daily ruleset on the homeserver.

How it attaches. The runner already captures the guest's traffic with tcpdump on
the guest's tap (Windows) or on the sandbox bridge filtered to the guest's MAC
(Linux), as root on the host. `follow` streams that growing capture file into
Suricata's stdin (`suricata -r /dev/stdin`) while the guest runs, and Suricata
writes eve.json into the run directory, which the live bridge reads as the run's
`eve` feed. When the run ends the runner stops tcpdump first, then this process:
it sends the rest of the file, closes Suricata's input and waits for it to finish,
so the same eve.json is the complete pass over the capture the report shows. If
the live pass failed (the container did not start, or Suricata stopped early),
the finished capture is streamed through a fresh container once more (`offline`,
also what a route without a live pass uses, such as CAPE's dump.pcap).

Isolation. Suricata never opens a network interface. Its container has no
network (--network none: only a loopback), no capabilities, no new privileges, a
read-only root, an unprivileged user (65534), and read-only mounts of the
ruleset and the configuration; its only writable mount is the run's ids/
directory; the capture is opened by this process (root, on the host) and piped
in, so the container never mounts it. It cannot put a packet on the tap, the bridge, the host or the
internet, whatever a rule says (no IPS or reject path exists without an
interface), and a guest that exploited a parser bug would land in a container
with nowhere to go. Nothing is added to the host's network: no interface, no
mirror, no tc or nft rule, so the netgw gate's evidence is unchanged.

Rules. `update-rules` (daily, from apiary-feeds-run.sh) runs suricata-update in
the same image with the VPS's sources (ET Open, OISF TrafficID, abuse.ch SSLBL
and JA3, etnetera aggressive, tgreen hunting; vps/docker-compose.yml) plus our
sandbox.rules, tests the result with `suricata -T` (no network) and activates
it as a release `<UTC stamp>-<sha256[:12] of suricata.rules>` under
/var/lib/apiary/rules/suricata-sandbox (`current` points at it). Each run
records the release it used, so the report states which ruleset produced the
alerts. The status row suricata-sandbox.json joins the feed freshness rows.

    sbx_ids.py follow --pcap FILE --out DIR --home-net IP --name NAME [--route R]
    sbx_ids.py offline --pcap FILE --out DIR --home-net IP --name NAME [--route R]
    sbx_ids.py summary --out DIR                 (print the run's ids record)
    sbx_ids.py update-rules [--root DIR] [--status FILE]
    sbx_ids.py ruleset [--root DIR]              (print the active release)
Stdlib only.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
# The derived, scanned and digest-pinned image the VPS runs (base-images/suricata-8.0.8,
# re-pinned by base-images.yml in every consumer, this one included).
IMAGE = os.environ.get(
    "SANDBOX_IDS_IMAGE",
    "ghcr.io/xore-inc/base-suricata:8.0.9@sha256:66b59abbfc7cc2fc50098442bbe6cef72f21778169b9c0b63d5009cda2f4b309",
)
ENGINE_VERSION = (
    re.search(r":(\d+\.\d+\.\d+)@", IMAGE).group(1)
    if re.search(r":(\d+\.\d+\.\d+)@", IMAGE)
    else ""
)
CONFIG = HERE / "suricata-sandbox.yaml"
LOCAL_RULES = HERE / "sandbox.rules"
DISABLE_CONF = HERE / "disable.conf"
RULES_ROOT = Path(os.environ.get("SANDBOX_IDS_RULES", "/var/lib/apiary/rules/suricata-sandbox"))
STATUS_FILE = (
    Path(os.environ.get("APIARY_RULES_ROOT", "/var/lib/apiary/rules"))
    / "status"
    / "suricata-sandbox.json"
)
DOCKER = os.environ.get("DOCKER", "docker")
UID = 65534
# The VPS's suricata-update sources (vps/docker-compose.yml, suricata-update).
SOURCES = (
    "et/open",
    "oisf/trafficid",
    "abuse.ch/sslbl-blacklist",
    "abuse.ch/sslbl-ja3",
    "etnetera/aggressive",
    "tgreen/hunting",
)
KEEP_RELEASES = 5
MAX_ALERTS = 1000  # full records kept in the run's result
MAX_RECORD_BYTES = 256 * 1024  # one EVE record; above it the bulk fields are dropped (named)
MAX_ALERT_BYTES = 6 * 1024 * 1024  # all records together (the result document caps at 32 MiB)
# #5273: no file of the detector grows past this (the kernel stops the writes);
# the run's ids record names what was cut.
MAX_OUTPUT_BYTES = int(os.environ.get("SANDBOX_IDS_MAX_OUTPUT_BYTES", str(2 * 1024**3)))
BULK_FIELDS = (
    "packet",
    "payload",
    "payload_printable",
    "http.http_response_body",
    "http.http_response_body_printable",
    "http.http_request_body",
    "http.http_request_body_printable",
)
NAME = re.compile(r"^[A-Za-z0-9_.-]{1,96}$")
HOME_NET = re.compile(r"^[0-9./,]{7,128}$")
READY_MARK = "engine started"  # matched case-insensitively in suricata.log


def now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(path: Path, data, mode: int = 0o600) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    with os.fdopen(fd, "w") as handle:
        json.dump(data, handle, indent=1, sort_keys=True)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def create_file(path: Path):
    """A new regular file in the container's folder, whatever stood there before.
    That folder belongs to the container, so root never opens a name in it that
    something else created: the old name goes and O_EXCL makes ours."""
    path.unlink(missing_ok=True)
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    return os.fdopen(os.open(path, flags, 0o600), "w+b")


def open_regular(path: Path):
    """Reads a file the container wrote: a link, pipe or device is an OSError."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(f"not a regular file: {path.name}")
    return os.fdopen(fd, "rb")


# --- the ruleset --------------------------------------------------------------------


def active_release(root: Path = RULES_ROOT) -> dict:
    """The release `current` points at, with its directory; {} when there is none."""
    current = root / "current"
    try:
        target = current.resolve(strict=True)
        info = json.loads((target / "release.json").read_text())
    except (OSError, ValueError):
        return {}
    if not (target / "suricata.rules").is_file() or not isinstance(info, dict):
        return {}
    info["dir"] = str(target)
    return info


def count_rules(path: Path) -> int:
    n = 0
    with open(path, errors="replace") as handle:
        for line in handle:
            if re.match(r"^(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass|config)\s", line):
                n += 1
    return n


def docker_base(name: str = "") -> list:
    """The container every Suricata here runs in: no network, no capabilities."""
    argv = [
        DOCKER,
        "run",
        "--rm",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--tmpfs",
        "/tmp:size=64m",  # noqa: S108 - tmpfs mount inside the container
        "--user",
        f"{UID}:{UID}",
        "--pids-limit",
        "256",
        "--memory",
        "3g",
        "--cpus",
        "2",
        "--log-driver",
        "none",
    ]
    if name:
        argv += ["--name", name]
    return argv


def readable_by_detector(path: Path, mode: int) -> None:
    """Root-owned, group 65534 (the detection container's user): it reads the
    ruleset and nobody else on the host needs to."""
    os.chown(path, 0, UID)
    os.chmod(path, mode)


def image_uid(user: str) -> int:
    done = subprocess.run(
        [
            DOCKER,
            "run",
            "--rm",
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--log-driver",
            "none",
            "--entrypoint",
            "id",
            IMAGE,
            "-u",
            user,
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if done.returncode != 0 or not done.stdout.strip().isdigit():
        raise RuntimeError(f"cannot read the image's {user} uid: {done.stderr.strip()[:200]}")
    return int(done.stdout.strip())


def update_rules(root: Path = RULES_ROOT, status_file: Path = STATUS_FILE) -> dict:
    """Fetch, test and activate a ruleset release; record the outcome in the status row."""
    root.mkdir(mode=0o750, parents=True, exist_ok=True)
    (root / "releases").mkdir(mode=0o750, exist_ok=True)
    attempted = now_iso()
    status = {
        "source": "suricata-sandbox",
        "kind": "ids-rules",
        "upstream": "Suricata ET Open + the VPS's enabled sources and our sandbox rules (suricata-update on the homeserver, for the sandbox runs)",
        "status": "failed",
        "last_attempt_at": attempted,
        "stale_after_hours": 36,
        "schedule": "daily (apiary-feeds-daily)",
        "licence": {
            "name": "per source (ET Open: MIT / GPLv2)",
            "url": "https://rules.emergingthreats.net/OPEN_download_instructions.html",
        },
        "loaded_in_engine": True,
        "last_error": "",
        "counts": {},
    }
    try:
        old = json.loads(status_file.read_text())
        if old.get("synced_at"):
            status["synced_at"] = old["synced_at"]
    except (OSError, ValueError):
        pass
    staging = Path(tempfile.mkdtemp(dir=root, prefix=".staging-"))
    try:
        # suricata-update reads the image's /etc/suricata (owned by its suricata user,
        # 0640), so the fetch runs as that user, not as root.
        owner = image_uid("suricata")
        os.chmod(staging, 0o700)
        os.chown(staging, owner, owner)
        script = (
            "set -e; suricata-update update-sources; "
            + " ".join(f"suricata-update enable-source {s};" for s in SOURCES)
            + " suricata-update --suricata-conf /cfg/suricata.yaml --local /local/sandbox.rules --disable-conf /local/disable.conf --no-test --no-reload;"
            " cp /etc/suricata/reference.config /var/lib/suricata/rules/reference.config 2>/dev/null || true"
        )
        # The fetch is the only step with a network (the default bridge, to reach the
        # rule sources); it runs no capture and reads nothing of a run.
        argv = [
            DOCKER,
            "run",
            "--rm",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--read-only",
            "--tmpfs",
            "/tmp:size=256m",  # noqa: S108 - tmpfs mount inside the container
            "--user",
            f"{owner}:{owner}",
            "-e",
            "HOME=/tmp",
            "--log-driver",
            "none",
            "-v",
            f"{staging}:/var/lib/suricata",
            "-v",
            f"{CONFIG}:/cfg/suricata.yaml:ro",
            "-v",
            f"{LOCAL_RULES}:/local/sandbox.rules:ro",
            "-v",
            f"{DISABLE_CONF}:/local/disable.conf:ro",
            "--entrypoint",
            "sh",
            IMAGE,
            "-c",
            script,
        ]
        done = subprocess.run(argv, capture_output=True, text=True, timeout=1800)
        (root / "last-update.log").write_text(done.stdout[-200000:] + done.stderr[-200000:])
        rules = staging / "rules" / "suricata.rules"
        if done.returncode != 0 or not rules.is_file():
            raise RuntimeError(
                f"suricata-update failed (rc {done.returncode}): {(done.stderr or done.stdout)[-400:].strip()}"
            )
        built = staging / "rules"
        if not (built / "classification.config").is_file():
            raise RuntimeError("the release has no classification.config")
        # Written by the fetch's user; from here on root's, readable by the detection user.
        readable_by_detector(built, 0o750)
        for path in built.iterdir():
            if path.is_file() and not path.is_symlink():
                readable_by_detector(path, 0o640)
        (built / "threshold.config").write_text("# no thresholds: every alert of a run is kept\n")
        readable_by_detector(built / "threshold.config", 0o640)
        # Load the release in the detection container before anything uses it.
        test = subprocess.run(
            docker_base()
            + [
                "-v",
                f"{built}:/rules:ro",
                "-v",
                f"{CONFIG}:/cfg/suricata.yaml:ro",
                "--entrypoint",
                "suricata",
                IMAGE,
                "-T",
                "-c",
                "/cfg/suricata.yaml",
                "-l",
                "/tmp",  # noqa: S108 - log dir inside the container
            ],
            capture_output=True,
            text=True,
            timeout=900,
        )
        (root / "last-test.log").write_text(test.stdout[-200000:] + test.stderr[-200000:])
        if test.returncode != 0:
            raise RuntimeError(
                f"suricata -T rejected the release (rc {test.returncode}): {(test.stderr or test.stdout)[-400:].strip()}"
            )
        digest = sha256_file(rules)
        count = count_rules(rules)
        current = active_release(root)
        if current.get("sha256") == digest:
            release = current
            note = "unchanged"
        else:
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            version = f"{stamp}-{digest[:12]}"
            target = root / "releases" / version
            target.mkdir(mode=0o750)
            readable_by_detector(target, 0o750)
            for name in ("suricata.rules", "classification.config", "reference.config"):
                if (built / name).is_file():
                    shutil.copyfile(built / name, target / name)
                    readable_by_detector(target / name, 0o640)
            shutil.copyfile(LOCAL_RULES, target / "sandbox.rules")
            (target / "threshold.config").write_text(
                "# no thresholds: every alert of a run is kept\n"
            )
            for name in ("sandbox.rules", "threshold.config"):
                readable_by_detector(target / name, 0o640)
            sources = {}
            for path in sorted((staging / "update" / "cache").glob("*")):
                if path.is_file() and path.name != "index.yaml":
                    sources[path.name] = sha256_file(path)[:16]
            release = {
                "version": version,
                "sha256": digest,
                "rules": count,
                "built_at": now_iso(),
                "sources": list(SOURCES) + ["apiary/sandbox.rules"],
                "source_files": sources,
                "sandbox_rules_sha256": sha256_file(LOCAL_RULES),
                "engine": {"name": "Suricata", "version": ENGINE_VERSION, "image": IMAGE},
            }
            write_json(target / "release.json", release)
            link = root / f".current-{stamp}"
            os.symlink(f"releases/{version}", link)
            os.replace(link, root / "current")
            note = "activated"
            prune(root, version)
        status.update(
            status="ok",
            synced_at=now_iso(),
            version=release["version"],
            upstream_release=release["sha256"][:12],
            counts={"rules": release.get("rules", count)},
            last_error="",
        )
        result = {
            "result": note,
            "version": release["version"],
            "rules": release.get("rules", count),
            "sha256": release["sha256"],
        }
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        status.update(status="failed", last_error=str(exc)[:500])
        current = active_release(root)
        if current:
            status.update(
                version=current.get("version", ""),
                upstream_release=current.get("sha256", "")[:12],
                counts={"rules": current.get("rules", 0)},
            )
        result = {"result": "error", "error": str(exc)[:500], "version": current.get("version", "")}
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    try:
        status_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        write_json(status_file, status)
    except OSError:
        pass
    return result


def prune(root: Path, keep_version: str) -> None:
    releases = sorted(p for p in (root / "releases").iterdir() if p.is_dir())
    for path in releases[:-KEEP_RELEASES]:
        if path.name != keep_version:
            shutil.rmtree(path, ignore_errors=True)


# --- one run ------------------------------------------------------------------------


def prepare_out(out: Path) -> None:
    """The container's only writable mount; the host side reads it as root."""
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chown(out, UID, UID)
    os.chmod(out, 0o700)


def detect_argv(release: dict, out: Path, home_net: str, name: str) -> list:
    """Suricata reading a capture from its stdin: the host side (root) opens the
    file, so the container needs no mount of it and no read access to it."""
    argv = docker_base(name) + [
        "--ulimit",
        f"fsize={MAX_OUTPUT_BYTES}",
        "-i",
        "-v",
        f"{release['dir']}:/rules:ro",
        "-v",
        f"{CONFIG}:/cfg/suricata.yaml:ro",
        "-v",
        f"{out}:/out",
    ]
    return argv + [
        "--entrypoint",
        "suricata",
        IMAGE,
        "-c",
        "/cfg/suricata.yaml",
        "-l",
        "/out",
        "-k",
        "none",
        "--set",
        f"vars.address-groups.HOME_NET=[{home_net}]",
        "-r",
        "/dev/stdin",
    ]


def remove_container(name: str) -> None:
    subprocess.run([DOCKER, "rm", "-f", name], capture_output=True, text=True, timeout=60)


class Follower:
    """Streams a growing capture file into a Suricata container's stdin."""

    def __init__(self, pcap: Path, out: Path, home_net: str, name: str, release: dict):
        self.pcap, self.out, self.home_net, self.release = pcap, out, home_net, release
        self.name = f"sbx-ids-{name}"[:120]
        self.proc = None
        self.fed = 0
        self.pipe_error = ""
        self.stopping = threading.Event()
        self.thread = None
        self.started_at = time.time()
        self.ready_at = 0.0

    def start(self) -> None:
        remove_container(self.name)
        with create_file(self.out / "docker.log") as log:
            self.proc = subprocess.Popen(
                detect_argv(self.release, self.out, self.home_net, self.name),
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=log,
            )
        self.thread = threading.Thread(target=self._feed, daemon=True)
        self.thread.start()

    def _feed(self) -> None:
        handle = None
        quiet_rounds = 0
        try:
            while True:
                if handle is None:
                    try:
                        handle = open(self.pcap, "rb")
                    except FileNotFoundError:
                        if self.stopping.is_set():
                            return
                        time.sleep(0.2)
                        continue
                data = handle.read(1 << 20)
                if data:
                    quiet_rounds = 0
                    self.proc.stdin.write(data)
                    self.proc.stdin.flush()
                    self.fed += len(data)
                    continue
                if self.stopping.is_set():
                    # The writer has stopped (the runner stops tcpdump first): two empty
                    # reads half a second apart and the file is complete.
                    quiet_rounds += 1
                    if quiet_rounds >= 2:
                        return
                time.sleep(0.5 if self.stopping.is_set() else 0.2)
        except (BrokenPipeError, ValueError, OSError) as exc:
            self.pipe_error = f"{type(exc).__name__}: {exc}"[:300]
        finally:
            if handle:
                handle.close()
            try:
                self.proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass

    def poll_ready(self) -> None:
        if self.ready_at:
            return
        try:
            with open_regular(self.out / "suricata.log") as log:
                if READY_MARK in log.read().decode("utf-8", "replace").lower():
                    self.ready_at = time.time()
        except OSError:
            pass

    def stop(self, timeout: int = 900) -> int:
        self.stopping.set()
        if self.thread:
            self.thread.join(timeout)
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            remove_container(self.name)
            self.proc.kill()
            return -9


def offline(pcap: Path, out: Path, home_net: str, name: str, release: dict) -> tuple[int, str]:
    """One pass over a finished capture, streamed in the same way."""
    container = f"sbx-ids-offline-{name}"[:120]
    remove_container(container)
    try:
        with open(pcap, "rb") as source, create_file(out / "docker-offline.log") as log:
            done = subprocess.run(
                detect_argv(release, out, home_net, container),
                stdin=source,
                stdout=subprocess.DEVNULL,
                stderr=log,
                timeout=1800,
            )
            log.seek(0)
            tail = log.read()[-400:].decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        remove_container(container)
        return -9, "the offline pass timed out"
    except OSError as exc:
        return -1, str(exc)
    return done.returncode, tail


def cut_files(out: Path) -> list:
    """The detector's files that reached MAX_OUTPUT_BYTES."""
    cut = []
    for path in sorted(out.iterdir()):
        info = path.lstat()
        if stat.S_ISREG(info.st_mode) and info.st_size >= MAX_OUTPUT_BYTES:
            cut.append(path.name)
    return cut


def run(args, live: bool) -> int:
    out = Path(args.out).absolute()
    pcap = Path(args.pcap).absolute()
    if not NAME.match(args.name) or not HOME_NET.match(args.home_net):
        print("bad name or home net", file=sys.stderr)
        return 2
    prepare_out(out)
    release = active_release(Path(args.root))
    facts = {
        "engine": {"name": "Suricata", "version": ENGINE_VERSION, "image": IMAGE},
        "route": args.route,
        "home_net": args.home_net,
        "capture": {"file": pcap.name},
        "started_at": now_iso(),
        "mode": "live" if live else "offline",
        "status": "ok",
        "error": "",
        "isolation": "no network (only loopback), no capabilities, read-only root, uid 65534; reads the run's capture, opens no interface",
    }
    if release:
        facts["ruleset"] = {
            k: release[k]
            for k in ("version", "sha256", "rules", "built_at", "sources", "sandbox_rules_sha256")
            if k in release
        }
    else:
        facts.update(
            status="no-ruleset",
            error=f"no active ruleset under {args.root} (sbx_ids.py update-rules)",
        )
        write_json(out / "facts.json", facts)
        write_json(out / "summary.json", summary(out))
        print(json.dumps({"status": facts["status"], "error": facts["error"]}))
        return 0
    write_json(out / "facts.json", facts)
    rc = None
    if live:
        stop = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        signal.signal(signal.SIGINT, lambda *_: stop.set())
        follower = Follower(pcap, out, args.home_net, args.name, release)
        follower.start()
        deadline = time.time() + args.max_seconds
        # Until the runner says the capture is complete. If Suricata stops early the
        # wait goes on all the same: the offline pass below must read the whole file.
        while not stop.is_set() and time.time() < deadline:
            follower.poll_ready()
            stop.wait(1)
        follower.poll_ready()
        rc = follower.stop()
        follower.poll_ready()
        facts["fed_bytes"] = follower.fed
        if follower.ready_at:
            facts["ready_seconds"] = round(follower.ready_at - follower.started_at, 1)
        if follower.pipe_error:
            facts["pipe_error"] = follower.pipe_error
    size = pcap.stat().st_size if pcap.exists() else 0
    facts["capture"]["bytes"] = size
    live_ok = live and rc == 0 and (out / "eve.json").exists() and facts.get("fed_bytes", 0) >= size
    # A pass stopped by the output limit is not repeated: it would be cut again.
    live_ok = live_ok or (live and "eve.json" in cut_files(out))
    if live and not live_ok:
        facts["live_error"] = f"live pass rc {rc}, fed {facts.get('fed_bytes', 0)} of {size} bytes"
        if (out / "eve.json").exists():
            os.replace(out / "eve.json", out / "eve-live-partial.json")
    if not live_ok:
        if size <= 24:
            facts.update(status="no-capture", error="the run's capture is empty")
        else:
            facts["mode"] = "offline" if not live else "offline-after-live"
            rc, err = offline(pcap, out, args.home_net, args.name, release)
            if rc != 0 or not (out / "eve.json").exists():
                facts.update(status="failed", error=f"suricata rc {rc}: {err.strip()}"[:500])
    cut = cut_files(out)
    if cut:
        facts.update(output_cut=cut, output_limit_bytes=MAX_OUTPUT_BYTES)
    facts["finished_at"] = now_iso()
    write_json(out / "facts.json", facts)
    record = summary(out)
    write_json(out / "summary.json", record)
    print(
        json.dumps(
            {k: record.get(k) for k in ("status", "mode", "alerts_total", "ready_seconds", "error")}
        )
    )
    return 0


def _drop(record: dict, dotted: str) -> bool:
    parts = dotted.split(".")
    node = record
    for part in parts[:-1]:
        node = node.get(part) if isinstance(node, dict) else None
        if node is None:
            return False
    if isinstance(node, dict) and parts[-1] in node:
        del node[parts[-1]]
        return True
    return False


def summary(out: Path) -> dict:
    """The run's `ids` record: engine, ruleset, how it ran, and every alert as
    Suricata wrote it (bounded; a record over MAX_RECORD_BYTES loses its packet
    and body fields, which are named in `_dropped`)."""
    try:
        with open_regular(out / "facts.json") as handle:
            facts = json.loads(handle.read())
    except (OSError, ValueError):
        facts = {"status": "failed", "error": "no facts.json"}
    alerts, total, kept_bytes, truncated = [], 0, 0, False
    signatures: dict = {}
    severities: dict = {}
    try:
        eve = open_regular(out / "eve.json")
    except OSError:
        eve = None
    if eve:
        with eve as handle:
            for raw in handle:
                try:
                    ev = json.loads(raw)
                except ValueError:
                    continue
                if (
                    not isinstance(ev, dict)
                    or ev.get("event_type") != "alert"
                    or not isinstance(ev.get("alert"), dict)
                ):
                    continue
                total += 1
                a = ev["alert"]
                key = str(a.get("signature_id", ""))
                sig = signatures.setdefault(
                    key,
                    {
                        "sid": a.get("signature_id"),
                        "gid": a.get("gid"),
                        "rev": a.get("rev"),
                        "signature": a.get("signature", ""),
                        "category": a.get("category", ""),
                        "severity": a.get("severity"),
                        "count": 0,
                        "first": ev.get("timestamp", ""),
                    },
                )
                sig["count"] += 1
                sev = str(a.get("severity", ""))
                severities[sev] = severities.get(sev, 0) + 1
                if len(alerts) >= MAX_ALERTS or kept_bytes >= MAX_ALERT_BYTES:
                    truncated = True
                    continue
                if len(raw) > MAX_RECORD_BYTES:
                    dropped = [f for f in BULK_FIELDS if _drop(ev, f)]
                    ev["_dropped"] = dropped
                    raw = json.dumps(ev).encode()
                kept_bytes += len(raw)
                alerts.append(ev)
    record = dict(facts)
    record.update(
        alerts_total=total,
        alerts_truncated=truncated,
        alerts=alerts,
        signatures=sorted(signatures.values(), key=lambda s: (-(s["count"]), str(s["signature"])))[
            :500
        ],
        by_severity=severities,
        eve_file="eve.json" if eve else "",
    )
    return record


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("follow", "offline"):
        p = sub.add_parser(name)
        p.add_argument("--pcap", required=True)
        p.add_argument("--out", required=True)
        p.add_argument("--home-net", required=True)
        p.add_argument("--name", required=True)
        p.add_argument("--route", default="")
        p.add_argument("--root", default=str(RULES_ROOT))
        p.add_argument("--max-seconds", type=int, default=6 * 3600)
    p = sub.add_parser("summary")
    p.add_argument("--out", required=True)
    p = sub.add_parser("update-rules")
    p.add_argument("--root", default=str(RULES_ROOT))
    p.add_argument("--status", default=str(STATUS_FILE))
    p = sub.add_parser("ruleset")
    p.add_argument("--root", default=str(RULES_ROOT))
    args = parser.parse_args(argv)
    if args.cmd == "follow":
        return run(args, live=True)
    if args.cmd == "offline":
        return run(args, live=False)
    if args.cmd == "summary":
        print(json.dumps(summary(Path(args.out))))
        return 0
    if args.cmd == "update-rules":
        result = update_rules(Path(args.root), Path(args.status))
        print(json.dumps(result))
        return 0 if result["result"] != "error" else 1
    print(json.dumps(active_release(Path(args.root))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
