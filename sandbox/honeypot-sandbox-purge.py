#!/usr/bin/env python3
"""honeypot-sandbox-purge.py: run retention purge on the sandbox host (#4102, #4226).

The backend never deletes host files. When a run's auto-delete date passes, the
retention sweep writes one marker into the Linux sandbox request spool:

  * version 1, `<linux job>.purge`: one Linux sandbox job's files (phase 1);
  * version 2, `<run id>.purge`: every artifact of the run, by type
    (run_purge.rs `Artifact`): linux-job, windows-job, cape-result,
    ghidra-result, revdeck-result, statictools-result, tool.

Each entry is checked for its shape again and mapped to a fixed set of paths
under fixed roots. Nothing outside those paths is touched, symlinks are never
followed, and a path that resolves elsewhere is kept and reported. A CAPE
result also deletes its CAPE task through the CAPE API. Files a URL run's
browser downloaded go with the Windows job unless another kept result lists
them. For version 2 a receipt `purge-<run id>.receipt` (JSON) is written
beside the Linux exports, which the backend reads: what was removed, and
`verified` only when every listed path is gone. The backend deletes the run's
index documents and the run only after that.

With `"dry_run": true` in the marker, or `--dry-run` on the command line,
nothing is removed: the receipt lists what would be.

Usage: honeypot-sandbox-purge.py [--dry-run] [--marker FILE]   (default: drain the spool)
Stdlib only. Runs as root from honeypot-sandbox-purge.service.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

PENDING = Path(
    os.environ.get("SANDBOX_PURGE_PENDING", "/var/lib/honeypot-sandbox/requests/pending")
)
REJECTED = Path(
    os.environ.get("SANDBOX_PURGE_REJECTED", "/var/lib/honeypot-sandbox/requests/rejected")
)
RECEIPTS = Path(os.environ.get("SANDBOX_PURGE_RECEIPTS", "/var/lib/honeypot-sandbox/export"))
ROOTS = {
    "linux-export": Path(
        os.environ.get("SANDBOX_LINUX_EXPORT", "/var/lib/honeypot-sandbox/export")
    ),
    "linux-results": Path(
        os.environ.get("SANDBOX_LINUX_RESULTS", "/var/lib/honeypot-sandbox/results")
    ),
    "windows-export": Path(
        os.environ.get("SANDBOX_WINDOWS_EXPORT", "/var/lib/honeypot-windows-sandbox/export")
    ),
    "windows-runs": Path(
        os.environ.get("SANDBOX_WINDOWS_RUNS", "/var/lib/honeypot-windows-sandbox/runs")
    ),
    "samples": Path(os.environ.get("SANDBOX_SAMPLES", "/var/lib/honeypot-sandbox/inbox/samples")),
    "cape-results": Path(os.environ.get("SANDBOX_CAPE_RESULTS", "/var/lib/honeypot-cape/results")),
    "ghidra-results": Path(
        os.environ.get("SANDBOX_GHIDRA_RESULTS", "/var/lib/honeypot-ghidra/results")
    ),
    "revdeck-results": Path(
        os.environ.get("SANDBOX_REVDECK_RESULTS", "/var/lib/honeypot-revdeck/results")
    ),
    "tools": Path(os.environ.get("RUN_TOOLS_DIR", "/var/lib/apiary-uploads/tools")),
    "downloads": Path(os.environ.get("RUN_DOWNLOADS_DIR", "/var/lib/apiary-uploads/run-downloads")),
}
CAPE_DEFAULTS = Path(os.environ.get("CAPE_DEFAULTS", "/etc/default/honeypot-cape"))

LINUX_JOB = re.compile(r"^linux-\d{8}T\d{6}Z-[0-9a-f]{12}$")
WINDOWS_JOB = re.compile(r"^windows-\d{8}T\d{6}-[0-9a-f]{12}$")
RUN_ID = re.compile(r"^run_[0-9a-f]{64}$")
SHA = re.compile(r"^[0-9a-f]{64}$")
KIND = "purge-run-artifacts"
MAX_ARTIFACTS = 64

LINUX_SUFFIXES = (
    ".json",
    ".diagnostics.zip",
    ".host.pcap",
    ".guest.pcap",
    ".sslkeys.log",
    ".screen.webm",
    ".screen.meta",
)
WINDOWS_SUFFIXES = (
    ".json",
    ".diagnostics.zip",
    ".host.pcap",
    ".sslkeys.log",
    ".screenshots.zip",
    ".screenshots.png",
    ".screen.webm",
    ".screen.meta",
)
CAPE_SUFFIXES = ("_cape.json", ".host.pcap", ".sslkeys.log", ".screen.webm", ".screen.meta")
GHIDRA_SUFFIXES = (
    "_ghidra.json",
    "_ghidra_report.html",
    "_callgraph.svg",
    "_callgraph.dot",
    "_ghidra_revdeck_transcript.json",
    "_ghidra_report.pdf",
)
REVDECK_SUFFIXES = ("_revdeck.json", "_revdeck_transcript.json")


def log(msg: str) -> None:
    subprocess.run(["logger", "-t", "honeypot-sandbox", msg], check=False)
    print(msg, flush=True)


def inside(root: Path, path: Path) -> bool:
    """The path is a plain entry directly or deeply under root, reached
    without following a link."""
    try:
        return os.path.realpath(path) == str(path) and str(path).startswith(str(root) + os.sep)
    except OSError:
        return False


class Purge:
    def __init__(self, dry_run: bool):
        self.dry_run = dry_run
        self.removed: list[str] = []
        self.kept: list[str] = []
        self.listed: list[Path] = []
        self.downloads_removed: list[str] = []
        self.errors: list[str] = []

    def remove(self, root_key: str, name: str) -> None:
        root = ROOTS[root_key]
        path = root / name
        if not (path.exists() or path.is_symlink()):
            return
        if path.is_symlink():
            self.kept.append(f"{path}: symlink, refused")
            return
        if not inside(root, path):
            self.kept.append(f"{path}: escapes {root}, kept")
            return
        self.listed.append(path)
        if self.dry_run:
            self.removed.append(str(path))
            return
        try:
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
            self.removed.append(str(path))
        except OSError as exc:
            self.errors.append(f"{path}: {exc}")

    def remaining(self) -> list[str]:
        if self.dry_run:
            return []
        return [str(p) for p in self.listed if p.exists() or p.is_symlink()]


def referenced_downloads(skip_job: str) -> set[str]:
    """SHA-256 of every download a kept Windows result still lists."""
    keep: set[str] = set()
    for path in ROOTS["windows-export"].glob("windows-*.json"):
        if path.name == f"{skip_job}.json" or path.is_symlink():
            continue
        try:
            data = json.loads(path.read_bytes()[: 16 << 20])
        except (OSError, ValueError):
            continue
        for item in data.get("downloads") or []:
            if isinstance(item, dict) and SHA.match(str(item.get("sha256", ""))):
                keep.add(item["sha256"])
    return keep


def windows_job(purge: Purge, job: str) -> None:
    result = ROOTS["windows-export"] / f"{job}.json"
    data = {}
    if result.is_file() and not result.is_symlink():
        try:
            data = json.loads(result.read_bytes()[: 16 << 20])
        except (OSError, ValueError):
            data = {}
    downloads = [
        d["sha256"]
        for d in data.get("downloads") or []
        if isinstance(d, dict) and SHA.match(str(d.get("sha256", "")))
    ]
    if downloads:
        keep = referenced_downloads(job)
        for sha in downloads:
            if sha in keep:
                purge.kept.append(f"download {sha[:16]}: another kept result lists it")
                continue
            before = len(purge.removed)
            purge.remove("downloads", sha)
            if len(purge.removed) > before:
                purge.downloads_removed.append(sha)
    target = data.get("target") or {}
    if target.get("kind") == "url" and SHA.match(str(data.get("sha256", ""))):
        purge.remove("samples", data["sha256"])  # the URL run's launcher
    for suffix in WINDOWS_SUFFIXES:
        purge.remove("windows-export", job + suffix)
    purge.remove("windows-runs", job)


def cape_config() -> tuple[str, str]:
    base, token = "http://127.0.0.1:8000", ""
    try:
        for line in CAPE_DEFAULTS.read_text().splitlines():
            if line.startswith("CAPE_API_BASE="):
                base = line.split("=", 1)[1].strip().strip('"')
            elif line.startswith("CAPE_API_TOKEN="):
                token = line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return base.rstrip("/"), token


def cape_result(purge: Purge, sha: str) -> None:
    result = ROOTS["cape-results"] / f"{sha}_cape.json"
    task_id = None
    if result.is_file() and not result.is_symlink():
        try:
            task_id = json.loads(result.read_bytes()[: 64 << 20]).get("task_id")
        except (OSError, ValueError):
            task_id = None
    if isinstance(task_id, int) and task_id > 0:
        base, token = cape_config()
        if not base.startswith(("http://127.0.0.1", "http://localhost")):
            purge.errors.append("CAPE_API_BASE is not loopback; CAPE task not deleted")
        elif purge.dry_run:
            purge.removed.append(f"cape task {task_id}")
        else:
            request = urllib.request.Request(
                f"{base}/apiv2/tasks/delete/{task_id}/",
                method="GET",
                headers={"Authorization": f"Token {token}"} if token else {},
            )
            try:
                with urllib.request.urlopen(request, timeout=60) as response:
                    body = json.loads(response.read(1 << 20) or b"{}")
                if (
                    body.get("error")
                    and "not found" not in str(body.get("error_value", "")).lower()
                ):
                    purge.errors.append(f"cape task {task_id}: {body.get('error_value')}")
                else:
                    purge.removed.append(f"cape task {task_id}")
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    purge.removed.append(f"cape task {task_id} (already gone)")
                else:
                    purge.errors.append(f"cape task {task_id}: HTTP {exc.code}")
            except (OSError, ValueError) as exc:
                purge.errors.append(f"cape task {task_id}: {exc}")
    for suffix in CAPE_SUFFIXES:
        purge.remove("cape-results", sha + suffix)


def apply(artifact: dict, purge: Purge) -> None:
    kind = artifact.get("type")
    if kind == "linux-job" and LINUX_JOB.match(str(artifact.get("job", ""))):
        job = artifact["job"]
        for suffix in LINUX_SUFFIXES:
            purge.remove("linux-export", job + suffix)
        purge.remove("linux-results", job)
    elif kind == "windows-job" and WINDOWS_JOB.match(str(artifact.get("job", ""))):
        windows_job(purge, artifact["job"])
    elif kind in (
        "cape-result",
        "ghidra-result",
        "revdeck-result",
        "statictools-result",
        "tool",
    ) and SHA.match(str(artifact.get("sha256", ""))):
        sha = artifact["sha256"]
        if kind == "cape-result":
            cape_result(purge, sha)
        elif kind == "ghidra-result":
            for suffix in GHIDRA_SUFFIXES:
                purge.remove("ghidra-results", sha + suffix)
        elif kind == "revdeck-result":
            for suffix in REVDECK_SUFFIXES:
                purge.remove("revdeck-results", sha + suffix)
        elif kind == "statictools-result":
            purge.remove("ghidra-results", sha + "_statictools.json")
        else:
            purge.remove("tools", sha)
    else:
        raise ValueError(f"artifact {artifact!r} has no known shape")


def validate(name: str, body: dict) -> tuple[int, str, list]:
    stem = name[: -len(".purge")]
    if body.get("kind") != KIND:
        raise ValueError("not a purge marker")
    if body.get("version") == 1:
        if not LINUX_JOB.match(stem) or body.get("job") != stem:
            raise ValueError("marker body does not match its name")
        return 1, stem, [{"type": "linux-job", "job": stem}]
    if body.get("version") == 2:
        if not RUN_ID.match(stem) or body.get("run_id") != stem:
            raise ValueError("marker body does not match its name")
        artifacts = body.get("artifacts")
        if (
            not isinstance(artifacts, list)
            or len(artifacts) > MAX_ARTIFACTS
            or not all(isinstance(a, dict) for a in artifacts)
        ):
            raise ValueError("artifacts are not a list of at most 64 objects")
        return 2, stem, artifacts
    raise ValueError("unknown marker version")


def write_receipt(run_id: str, receipt: dict) -> None:
    RECEIPTS.mkdir(parents=True, exist_ok=True)
    final = RECEIPTS / f"purge-{run_id}.receipt"
    tmp = RECEIPTS / f".purge-{run_id}.receipt.tmp"
    tmp.write_text(json.dumps(receipt, indent=1, sort_keys=True))
    # Owner-only mode; the backend (uid 65534) reads it through a named ACL entry.
    os.chmod(tmp, 0o600)
    subprocess.run(["setfacl", "-m", "u:65534:r", str(tmp)], check=False)
    os.replace(tmp, final)


def handle(marker: Path, force_dry_run: bool = False) -> dict:
    name = marker.name
    if marker.is_symlink() or not marker.is_file():
        raise ValueError("marker is not a regular file")
    body = json.loads(marker.read_bytes()[: 1 << 20])
    version, key, artifacts = validate(name, body)
    dry_run = force_dry_run or bool(body.get("dry_run"))
    purge = Purge(dry_run)
    for artifact in artifacts:
        apply(artifact, purge)  # shapes were all checked by precheck() first
    left = purge.remaining()
    receipt = {
        "run_id": key if version == 2 else "",
        "job": key if version == 1 else "",
        "version": version,
        "dry_run": dry_run,
        "purged_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "removed": purge.removed if not dry_run else [],
        "would_remove": purge.removed if dry_run else [],
        "downloads_removed": purge.downloads_removed if not dry_run else [],
        "kept": purge.kept,
        "errors": purge.errors,
        "remaining": left,
        "verified": (not dry_run) and not left and not purge.errors,
        "reason": "" if (not left and not purge.errors) else "; ".join((left + purge.errors)[:5]),
    }
    # A command-line dry run only prints; the backend's own dry run (marker
    # flag) gets its receipt.
    if version == 2 and not force_dry_run:
        write_receipt(key, receipt)
    log(
        f"purge {key}: {'would remove' if dry_run else 'removed'} {len(purge.removed)} item(s), kept {len(purge.kept)}, errors {len(purge.errors)}"
    )
    return receipt


def reject(marker: Path, reason: str) -> None:
    REJECTED.mkdir(parents=True, exist_ok=True, mode=0o700)
    log(f"purge refused for {marker.name}: {reason}")
    try:
        os.replace(marker, REJECTED / marker.name)
        (REJECTED / f"{marker.name}.error").write_text(reason + "\n")
    except OSError:
        pass


def precheck(marker: Path) -> None:
    """Every artifact's shape is checked before any of them is applied."""
    body = json.loads(marker.read_bytes()[: 1 << 20])
    _, _, artifacts = validate(marker.name, body)
    for artifact in artifacts:
        kind = artifact.get("type")
        ok = (
            (kind == "linux-job" and LINUX_JOB.match(str(artifact.get("job", ""))))
            or (kind == "windows-job" and WINDOWS_JOB.match(str(artifact.get("job", ""))))
            or (
                kind
                in ("cape-result", "ghidra-result", "revdeck-result", "statictools-result", "tool")
                and SHA.match(str(artifact.get("sha256", "")))
            )
        )
        if not ok or set(artifact) - {"type", "job", "sha256"}:
            raise ValueError(f"artifact {artifact!r} has no known shape")


# #4172: under CI (CI=true) a worker never runs on a live path: a test or a job
# that left a default in place would work against production.
LIVE_PATH = re.compile(
    r"^((/opt/stacks/apiary|/var/dockge|/mnt/usb-recovery|/etc/apiary|/var/lib/apiary|/var/lib/apiary-uploads)(/|$)|/var/lib/honeypot|/etc/honeypot|/run/honeypot|/run/lock/honeypot|/(ghidra|cape|windows-sandbox)-(requests|results))"
)


def refuse_live_paths(*paths: object) -> None:
    if os.environ.get("CI") != "true" or os.environ.get("APIARY_ALLOW_LIVE_PATHS") == "1":
        return
    live = [str(p) for p in paths if p and LIVE_PATH.match(os.path.normpath(str(p)))]
    if live:
        raise SystemExit(f"refusing live paths under CI=true (#4172): {', '.join(live)}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="list what would be removed; remove nothing, keep the marker",
    )
    parser.add_argument("--marker", type=Path, help="one marker file instead of the spool")
    args = parser.parse_args(argv)
    refuse_live_paths(args.marker or PENDING, REJECTED, RECEIPTS, *ROOTS.values())
    markers = [args.marker] if args.marker else sorted(PENDING.glob("*.purge"))
    rc = 0
    for marker in markers:
        try:
            precheck(marker)
            receipt = handle(marker, args.dry_run)
            if args.dry_run:
                print(json.dumps(receipt, indent=1))
            else:
                marker.unlink()
        except (OSError, ValueError) as exc:
            if args.dry_run:
                print(f"{marker.name}: refused: {exc}", file=sys.stderr)
            else:
                reject(marker, str(exc))
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
