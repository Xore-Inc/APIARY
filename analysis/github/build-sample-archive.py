#!/usr/bin/env python3
"""build-sample-archive.py -- build one per-sample password-protected archive from the
encrypted payload sample store (#4141).

Runs on the store host (homeserver), as root, next to the store. The sample is decrypted
with GPG and streamed straight into 7-Zip, so plaintext never touches disk. The archive is
7z with AES-256 and encrypted headers, named <sha256>.7z, and holds one member named after
the stored file (<sha256><ext>). The password is the documented constant `infected`, the
convention every public malware-sample archive uses. It is not a secret.

Checks, in order. Any failure removes the partial archive and exits non-zero:
  1. the INDEX.csv row exists for the requested SHA-256;
  2. the encrypted file's SHA-256 matches the enc_sha256 recorded when it was written;
  3. the decrypted stream hashes to the requested SHA-256 (and its size to size_bytes);
  4. the archive lists with the password, and not without it (headers are encrypted);
  5. the archive extracts to the same SHA-256 when read back from the archive.

The store passphrase is read from --passphrase-file, which defaults to
$PAYLOAD_STORE_PASSFILE (the same variable the store sync uses) and then
/etc/apiary-payload-store.pass. The passphrase is never printed or logged.

Output: JSON on stdout with the archive path, size and the verified SHA-256, and a
one-line status on stderr.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

# The research convention every public sample archive uses (payloads/README.md). It is not a
# secret, but it is read from the environment like the Honeypot workflow's own
# PAYLOAD_ARCHIVE_PASSWORD, so no literal password lives in code.
ARCHIVE_PASSWORD_ENV = "PAYLOAD_ARCHIVE_PASSWORD"  # noqa: S105 - the name of an env var, not its value
DEFAULT_STORE = "/mnt/usb-recovery/apiary-payload-samples"
DEFAULT_PASSFILE = "/etc/apiary-payload-store.pass"
CHUNK = 1 << 20


class ArchiveError(RuntimeError):
    """A check failed; the archive for this sample must not be used."""


def archive_password() -> str:
    value = os.environ.get(ARCHIVE_PASSWORD_ENV, "")
    if not value:
        raise ArchiveError(f"{ARCHIVE_PASSWORD_ENV} is not set (see github.env.example)")
    return value


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def find_row(store: Path, sha256: str) -> dict:
    index = store / "INDEX.csv"
    if not index.is_file():
        raise ArchiveError(f"no INDEX.csv in {store}")
    with open(index, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("sha256", "").lower() == sha256:
                return row
    raise ArchiveError(f"{sha256} is not in INDEX.csv")


def passphrase_file(arg: str | None) -> Path:
    path = Path(arg or os.environ.get("PAYLOAD_STORE_PASSFILE") or DEFAULT_PASSFILE)
    if not path.is_file() or path.stat().st_size == 0:
        raise ArchiveError(f"passphrase file {path} missing or empty")
    if path.stat().st_mode & 0o077:
        raise ArchiveError(f"passphrase file {path} must not be group or world readable")
    return path


def build(store: Path, sha256: str, out_dir: Path, pass_path: Path, sevenz: str) -> dict:
    password = archive_password()
    row = find_row(store, sha256)
    enc = store / row["store_path"]
    if not enc.is_file():
        raise ArchiveError(f"encrypted file missing: {row['store_path']}")
    if sha256_file(enc) != row["enc_sha256"]:
        raise ArchiveError("encrypted file SHA-256 does not match INDEX.csv")

    member = Path(row["store_path"]).name
    if member.endswith(".gpg"):
        member = member[: -len(".gpg")]
    if not member.startswith(sha256):
        raise ArchiveError("stored file name does not start with the sample SHA-256")

    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{sha256}.7z"
    tmp = out_dir / f".{sha256}.7z.tmp"
    tmp.unlink(missing_ok=True)

    gpg = subprocess.Popen(
        [
            "gpg",
            "--batch",
            "--quiet",
            "--no-tty",
            "--decrypt",
            "--passphrase-file",
            str(pass_path),
            str(enc),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    zip_cmd = [
        sevenz,
        "a",
        "-t7z",
        "-mhe=on",
        "-mhc=on",
        "-mx=5",
        f"-p{password}",
        f"-si{member}",
        str(tmp),
    ]
    zproc = subprocess.Popen(
        zip_cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )
    h = hashlib.sha256()
    size = 0
    try:
        for block in iter(lambda: gpg.stdout.read(CHUNK), b""):
            h.update(block)
            size += len(block)
            zproc.stdin.write(block)
        zproc.stdin.close()
    except BrokenPipeError:
        pass
    finally:
        gpg.stdout.close()
    gpg_err = gpg.stderr.read().decode("utf-8", "replace")
    gpg.stderr.close()
    gpg_rc = gpg.wait()
    z_err = zproc.stderr.read().decode("utf-8", "replace")
    zproc.stderr.close()
    z_rc = zproc.wait()

    def fail(msg: str) -> ArchiveError:
        tmp.unlink(missing_ok=True)
        out.unlink(missing_ok=True)
        return ArchiveError(msg)

    if gpg_rc != 0:
        raise fail(f"gpg decrypt failed ({gpg_rc}): {gpg_err[-200:]}")
    if h.hexdigest() != sha256:
        raise fail("decrypted sample does not hash to the requested SHA-256")
    if size != int(row["size_bytes"]):
        raise fail(f"decrypted size {size} != INDEX size_bytes {row['size_bytes']}")
    if z_rc != 0:
        raise fail(f"7z failed ({z_rc}): {z_err[-200:]}")
    os.replace(tmp, out)
    os.chmod(out, 0o600)

    verify_archive(sevenz, out, member, sha256, fail, password)
    return {
        "sha256": sha256,
        "member": member,
        "archive": str(out),
        "archive_bytes": out.stat().st_size,
        "sample_bytes": size,
    }


def verify_archive(
    sevenz: str, archive: Path, member: str, sha256: str, fail, password: str
) -> None:
    ok = subprocess.run(
        [sevenz, "t", f"-p{password}", str(archive)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if ok.returncode != 0:
        raise fail("archive integrity test failed")
    wrong = subprocess.run([sevenz, "l", "-p-wrong", str(archive)], capture_output=True)
    if wrong.returncode == 0 and member.encode() in wrong.stdout:
        raise fail("archive headers are not encrypted (member name visible without the password)")
    extracted = subprocess.Popen(
        [sevenz, "x", "-so", f"-p{password}", str(archive)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    h = hashlib.sha256()
    for block in iter(lambda: extracted.stdout.read(CHUNK), b""):
        h.update(block)
    extracted.stdout.close()
    err = extracted.stderr.read()
    extracted.stderr.close()
    if extracted.wait() != 0 or h.hexdigest() != sha256:
        raise fail(f"archive does not extract to the requested SHA-256: {err[-200:]!r}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("sha256", help="sample SHA-256 (64 hex)")
    ap.add_argument("--store", default=os.environ.get("PAYLOAD_STORE_DEST", DEFAULT_STORE))
    ap.add_argument("--out-dir", required=True, help="scratch dir on the store host, mode 0700")
    ap.add_argument("--passphrase-file", default=None)
    ap.add_argument("--7z", dest="sevenz", default=os.environ.get("SEVENZ", "7za"))
    args = ap.parse_args(argv)

    sha = args.sha256.lower()
    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        print("sha256 must be 64 hex characters", file=sys.stderr)
        return 2
    try:
        result = build(
            Path(args.store),
            sha,
            Path(args.out_dir),
            passphrase_file(args.passphrase_file),
            args.sevenz,
        )
    except ArchiveError as e:
        print(f"build-sample-archive: {sha}: {e}", file=sys.stderr)
        return 1
    print(f"build-sample-archive: {sha}: archive verified", file=sys.stderr)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
