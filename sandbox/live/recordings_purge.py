#!/usr/bin/env python3
"""Deletes sandbox screen recordings past their expiry (#4220).

A recording is <job>.screen.webm with its sidecar <job>.screen.meta in a
route's export directory. The sidecar's expires_at is the run's auto-delete
date, or 30 days after the run when the run keeps itself (Xore, 2026-12-02).
A recording without a readable sidecar expires 30 days after its mtime.
Run hourly by honeypot-sandbox-recordings-purge.timer; prints one JSON line.

Usage: recordings_purge.py [--dry-run] DIR [DIR ...]
Stdlib only.
"""

import argparse
import json
import os
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_DAYS = 30


def expiry_of(video: Path) -> float:
    sidecar = video.with_name(video.name.removesuffix(".webm") + ".meta")
    try:
        text = json.loads(sidecar.read_text())["expires_at"]
        return (
            datetime.strptime(text.replace("+00:00", "Z")[:20], "%Y-%m-%dT%H:%M:%SZ")
            .replace(tzinfo=UTC)
            .timestamp()
        )
    except (OSError, ValueError, KeyError, TypeError):
        return video.stat().st_mtime + DEFAULT_DAYS * 86400


def purge(dirs: list[Path], now: float, dry_run: bool = False) -> dict:
    removed, kept, errors = [], 0, []
    for directory in dirs:
        if not directory.is_dir():
            continue
        for video in sorted(directory.glob("*.screen.webm")):
            if video.is_symlink() or not video.is_file():
                continue
            try:
                if expiry_of(video) > now:
                    kept += 1
                    continue
                sidecar = video.with_name(video.name.removesuffix(".webm") + ".meta")
                if not dry_run:
                    video.unlink()
                    if sidecar.exists() and not sidecar.is_symlink():
                        sidecar.unlink()
                removed.append(str(video))
            except OSError as exc:
                errors.append(f"{video}: {exc}")
    return {
        "removed": len(removed),
        "kept": kept,
        "errors": errors,
        "files": removed[:50],
        "dry_run": dry_run,
    }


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
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("dirs", nargs="+")
    args = parser.parse_args(argv)
    refuse_live_paths(*args.dirs)
    result = purge([Path(d) for d in args.dirs], time.time(), args.dry_run)
    print(json.dumps(result))
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
