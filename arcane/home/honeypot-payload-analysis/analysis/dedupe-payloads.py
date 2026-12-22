#!/usr/bin/env python3
"""Deduplicate captured payloads without breaking their existing paths."""

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import time
from datetime import UTC, date, datetime
from pathlib import Path


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


DATE_DIR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def prune_old_directories(root: Path, retention_days: int, today: date | None = None) -> dict:
    """Delete date-named subdirectories of root older than retention_days.

    Built for Dionaea's bistreams/ (#112): every accepted connection, payload
    or not, gets its own raw-capture file under a YYYY-MM-DD directory,
    98%+ duplicated by repeat scanner traffic and otherwise unbounded.
    dedupe() below reclaims the duplication; this bounds the total window,
    which also keeps what dedupe() has to hash every pass from growing
    forever.

    Directory names are parsed as dates -- Dionaea's own convention for this
    tree -- rather than read from filesystem mtime, which the directory's
    last write sets unpredictably relative to the dates of files inside it.
    Anything that isn't a YYYY-MM-DD name is left alone: this prunes only
    what it can identify with certainty, never a guess.
    """
    if retention_days <= 0 or not root.exists():
        return {"directories_removed": 0, "bytes_removed": 0}
    today = today or datetime.now(UTC).date()
    removed_dirs = 0
    removed_bytes = 0
    for entry in sorted(root.iterdir()):
        if not entry.is_dir() or not DATE_DIR_RE.match(entry.name):
            continue
        try:
            entry_date = date.fromisoformat(entry.name)
        except ValueError:
            continue
        if (today - entry_date).days <= retention_days:
            continue
        try:
            removed_bytes += sum(f.stat().st_size for f in entry.rglob("*") if f.is_file())
            shutil.rmtree(entry)
            removed_dirs += 1
        except OSError:
            continue
    return {"directories_removed": removed_dirs, "bytes_removed": removed_bytes}


def candidates(roots):
    ignored = {"payload-dedupe.json", "applied.json"}
    for root in roots:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            try:
                if path.is_file() and not path.is_symlink() and path.name not in ignored:
                    yield path
            except OSError:
                continue


def open_index(state: Path) -> sqlite3.Connection:
    """The pass's own index, on disk next to the state file (#4901).

    Held in memory it grew with the capture corpus: at 1.78 million paths it
    filled the container's 2 GiB and swapped on every pass. It is rebuilt each
    pass, so a crash costs nothing and it needs no journal or fsync.
    """
    path = state.with_suffix(".index")
    path.unlink(missing_ok=True)
    index = sqlite3.connect(path, isolation_level=None)
    index.execute("PRAGMA journal_mode=OFF")
    index.execute("PRAGMA synchronous=OFF")
    index.execute("PRAGMA cache_size=-32768")
    # Paths are bytes: a captured file name need not be valid UTF-8.
    index.execute(
        "CREATE TABLE names (path BLOB PRIMARY KEY, dev INTEGER, ino INTEGER, size INTEGER)"
        " WITHOUT ROWID"
    )
    index.execute(
        "CREATE TABLE canonical (size INTEGER, sha256 TEXT, dev INTEGER, path BLOB,"
        " PRIMARY KEY (size, sha256, dev)) WITHOUT ROWID"
    )
    return index


def dedupe(roots, state: Path) -> dict:
    state.parent.mkdir(parents=True, exist_ok=True)
    index = open_index(state)
    try:
        result = _dedupe(roots, index, state.with_suffix(".index"))
    finally:
        index.close()
        state.with_suffix(".index").unlink(missing_ok=True)
    temporary = state.with_suffix(".tmp")
    temporary.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    temporary.replace(state)
    return result


def _dedupe(roots, index: sqlite3.Connection, index_path: Path) -> dict:
    hashed = 0
    linked = 0
    reclaimed = 0
    errors = []
    cross_device = 0
    paths_examined = 0
    bytes_hashed = 0

    # #1380: stat every candidate first and group by physical inode before
    # hashing anything. A pathname that already shares an inode with another
    # -- because a previous pass hardlinked them, or they arrived pre-linked
    # -- is the same on-disk bytes as every other name in its group, so each
    # group is hashed once and every member reuses that digest, instead of
    # rereading and rehashing every pathname on every pass regardless of
    # whether it was already linked.
    index.execute("BEGIN")
    for path in candidates(roots):
        if path == index_path:
            continue
        try:
            stat = path.stat()
        except OSError as error:
            errors.append(f"{path}: {error}")
            continue
        if stat.st_size == 0:
            continue
        # OR IGNORE: overlapping roots reach the same path twice.
        paths_examined += index.execute(
            "INSERT OR IGNORE INTO names VALUES (?, ?, ?, ?)",
            (os.fsencode(path), stat.st_dev, stat.st_ino, stat.st_size),
        ).rowcount
    index.execute("CREATE INDEX by_inode ON names (dev, ino, path)")
    index.execute("COMMIT")

    # One row per inode, its first name in path order, and the inodes in the
    # order of those names: that decides which physical file ends up canonical.
    groups = index.execute(
        "SELECT path, dev, ino, size FROM names AS n WHERE NOT EXISTS"
        " (SELECT 1 FROM names AS o WHERE o.dev = n.dev AND o.ino = n.ino AND o.path < n.path)"
        " ORDER BY path"
    )
    index.execute("BEGIN")
    for raw, dev, ino, size in groups:
        representative = Path(os.fsdecode(raw))
        try:
            sha256 = digest(representative)
        except (OSError, PermissionError) as error:
            errors.append(f"{representative}: {error}")
            continue
        hashed += 1
        bytes_hashed += size
        known = dict(
            index.execute(
                "SELECT dev, path FROM canonical WHERE size = ? AND sha256 = ?", (size, sha256)
            )
        )
        if dev not in known:
            if known:
                cross_device += 1
            index.execute("INSERT INTO canonical VALUES (?, ?, ?, ?)", (size, sha256, dev, raw))
            continue
        # Every name in this group already shares one inode, distinct from
        # `first`'s -- relink each of them so every pathname ends up
        # pointing at the canonical inode, same as the old per-path loop did
        # one path at a time.
        first = os.fsdecode(known[dev])
        for (name,) in index.execute(
            "SELECT path FROM names WHERE dev = ? AND ino = ? ORDER BY path", (dev, ino)
        ):
            path = Path(os.fsdecode(name))
            try:
                temporary = path.with_name(f".{path.name}.dedupe-{os.getpid()}")
                temporary.unlink(missing_ok=True)
                os.link(first, temporary)
                os.replace(temporary, path)
                linked += 1
                reclaimed += size
            except (OSError, PermissionError) as error:
                errors.append(f"{path}: {error}")

    return {
        "completed_at": datetime.now(UTC).isoformat(),
        "paths_examined": paths_examined,
        "files_hashed": hashed,
        "bytes_hashed": bytes_hashed,
        "duplicates_linked": linked,
        "bytes_reclaimed": reclaimed,
        "cross_device_duplicates_retained": cross_device,
        "errors": errors[:50],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    roots = [
        Path(item)
        for item in os.environ.get(
            "PAYLOAD_ROOTS",
            "/payloads/cowrie:/payloads/dionaea/binaries:/payloads/scripts/script-payloads",
        ).split(":")
        if item
    ]
    state = Path(os.environ.get("DEDUPE_STATE", "/state/payload-dedupe.json"))
    interval = max(300, int(os.environ.get("PAYLOAD_DEDUPE_INTERVAL", "3600")))
    # Off unless configured, same as the Ghidra/Windows spools elsewhere in
    # this repo: BISTREAMS_ROOT empty means the mount may not even be present
    # on every deployment shape. See #112.
    bistreams_root_env = os.environ.get("BISTREAMS_ROOT", "")
    bistreams_root = Path(bistreams_root_env) if bistreams_root_env else None
    # #261: default derives from the shared HONEYPOT_RETENTION_DAYS knob at
    # a 1:1 ratio, matching this repo's previous independent 30-day default.
    # BISTREAMS_RETENTION_DAYS still overrides directly.
    bistreams_retention_days = int(
        os.environ.get("BISTREAMS_RETENTION_DAYS", os.environ.get("HONEYPOT_RETENTION_DAYS", "30"))
    )
    while True:
        if bistreams_root is not None:
            # Prune before dedupe, not after: this bounds what dedupe has to
            # hash this pass rather than only bounding it for the next one.
            prune_result = prune_old_directories(bistreams_root, bistreams_retention_days)
            if prune_result["directories_removed"]:
                print(json.dumps({"bistreams_prune": prune_result}), flush=True)
        result = dedupe(roots, state)
        print(json.dumps(result), flush=True)
        if args.once:
            return
        time.sleep(interval)


if __name__ == "__main__":
    main()
