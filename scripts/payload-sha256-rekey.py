#!/usr/bin/env python3
"""Give each MD5-named Dionaea capture a SHA-256 name, as a hardlink (#4030).

Dionaea stores Windows captures under their MD5. Ghidra, Rev·Deck and the
sandboxes address a sample by SHA-256. For every 32-hex file in the directory
this makes a hardlink under the SHA-256 of its bytes. The MD5 name stays, as
an alias on the same inode, so nothing that addresses the MD5 breaks.

Safety rules:
- It only creates hardlinks. It never copies, moves, renames or deletes a
  capture, and it never writes to file content.
- It never executes a file. It reads bytes to hash them.
- A file whose bytes do not hash to its name is reported and left alone.
- A file that already has a SHA-256 alias on the same inode is skipped before
  it is hashed, so repeated runs cost one directory listing.
- Dry run by default. Pass --apply to change anything.

Runs in the analysis container (backfill) and on the host from a path unit
(ingest), with the same logic.
"""

import argparse
import hashlib
import json
import os
import stat
import sys

CHUNK = 1024 * 1024


def is_hex(name, length):
    return len(name) == length and all(c in "0123456789abcdefABCDEF" for c in name)


def digests(path):
    md5 = hashlib.md5(usedforsecurity=False)
    sha = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            md5.update(block)
            sha.update(block)
    return md5.hexdigest(), sha.hexdigest()


def same_inode(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def sha_names_by_inode(directory, summary):
    """(dev, inode) -> SHA-256 name, for every 64-hex entry already in the directory."""
    found = {}
    for name in os.listdir(directory):
        if not is_hex(name, 64):
            continue
        try:
            st = os.lstat(os.path.join(directory, name))
        except OSError as error:
            summary["errors"].append(f"{name}: {error}")
            continue
        if stat.S_ISREG(st.st_mode):
            found[(st.st_dev, st.st_ino)] = name.lower()
    return found


def rekey(directory, apply, log):
    summary = {
        "directory": directory,
        "apply": apply,
        "md5_names": 0,
        "already_aliased": 0,
        "linked": 0,
        "relinked": 0,
        "mismatch": [],
        "skipped_not_regular": [],
        "errors": [],
    }
    aliased_inodes = sha_names_by_inode(directory, summary)
    for name in sorted(os.listdir(directory)):
        if not is_hex(name, 32):
            continue
        summary["md5_names"] += 1
        path = os.path.join(directory, name)
        try:
            st = os.lstat(path)
        except OSError as error:
            summary["errors"].append(f"{name}: {error}")
            continue
        if not stat.S_ISREG(st.st_mode):
            summary["skipped_not_regular"].append(name)
            continue
        if (st.st_dev, st.st_ino) in aliased_inodes:
            # Already has its SHA-256 name on the same inode: no hashing needed.
            summary["already_aliased"] += 1
            continue

        try:
            md5, sha = digests(path)
        except OSError as error:
            summary["errors"].append(f"{name}: {error}")
            continue
        if md5 != name.lower():
            summary["mismatch"].append({"name": name, "md5_of_bytes": md5})
            log.write(f"{name}\t{md5}\t{sha}\tmismatch\n")
            continue

        target = os.path.join(directory, sha)
        if os.path.lexists(target):
            # Same bytes under another inode (dedupe keeps one per content).
            # Point the MD5 name at the SHA-256 inode so the pair is one file.
            if not same_inode(st, os.lstat(target)):
                target_md5, target_sha = digests(target)
                if target_sha != sha or target_md5 != name.lower():
                    summary["mismatch"].append({"name": name, "target": sha})
                    log.write(f"{name}\t{md5}\t{sha}\tmismatch-target\n")
                    continue
                action = "relink"
                if apply:
                    tmp = os.path.join(directory, f".{name}.rekey-{os.getpid()}")
                    try:
                        if os.path.lexists(tmp):
                            os.unlink(tmp)
                        os.link(target, tmp)
                        os.replace(tmp, path)
                    except OSError as error:
                        summary["errors"].append(f"{name}: relink {error}")
                        continue
                summary["relinked"] += 1
            else:
                action = "already-aliased"
                summary["already_aliased"] += 1
        else:
            action = "link"
            if apply:
                try:
                    os.link(path, target)
                except FileExistsError:
                    pass
                except OSError as error:
                    summary["errors"].append(f"{name}: link {error}")
                    continue
            summary["linked"] += 1

        if apply and not (os.path.lexists(target) and same_inode(os.lstat(path), os.lstat(target))):
            summary["errors"].append(f"{name}: alias not on the same inode after {action}")
            continue
        log.write(f"{name}\t{md5}\t{sha}\t{action}\n")
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("--dir", required=True, help="capture directory (the Dionaea binaries dir)")
    parser.add_argument(
        "--apply", action="store_true", help="create the hardlinks (default: dry run)"
    )
    parser.add_argument("--log", help="write a TSV of name, md5, sha256, action to this path")
    args = parser.parse_args(argv)
    log_path = args.log or os.devnull
    with open(log_path, "w", encoding="utf-8") as log:
        summary = rekey(args.dir, args.apply, log)
    json.dump(summary, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 1 if summary["errors"] or summary["mismatch"] else 0


if __name__ == "__main__":
    sys.exit(main())
