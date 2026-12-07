#!/usr/bin/env python3
"""publish-archive.py -- request the GitHub analysis of one stored sample (#4141).

Usage:
  publish-archive.py <sha256>                 publish (called by publish-sample.sh)
  publish-archive.py --check <sha256>         exit 0 when the encrypted store holds the sample
  publish-archive.py --decrypt-to <dir> <sha256>
                                              print the verified plaintext path inside <dir>;
                                              for the denylist gate only, the caller deletes <dir>

Publish runs on the store host (homeserver), from process-github-requests.sh after the
dry-run, denylist and daily-cap gates. Under the repo lock it:
  1. looks the sample up in the encrypted store index;
  2. builds the per-sample archive <sha256>.7z from the store (build-sample-archive.py);
  3. resets the Xore/Honeypot clone to origin/main;
  4. copies the archive to payloads/<platform>/<kind>/<family>/<YYYY-MM>/<sha256>.7z;
  5. sets payloads/INDEX.csv status to "analysis requested", commits as the project
     identity with no AI attribution, and pushes (the push starts the static scan);
  6. writes the pending record that collect-artifacts.py polls.

Exit codes: 0 pushed (or check/decrypt ok); 3 already known upstream (no push; the request
is terminal); 1 error. Plaintext never leaves a 0700 work dir on the store host.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import gh_analysis_lib as lib  # noqa: E402
from gh_analysis_lib import StepError  # noqa: E402

# Statuses that make a new request a no-op. "failed: <step>" may be requested again,
# and so may an old row whose archive was never requested.
ALREADY_KNOWN = ("analysed", "analysis requested")


def _load_builder():
    spec = importlib.util.spec_from_file_location(
        "build_sample_archive", HERE / "build-sample-archive.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def publish(sha: str) -> int:
    row = lib.store_row(sha)
    stored = Path(row["store_path"]).name
    ext = stored[len(sha) : -len(".gpg")] if stored.endswith(".gpg") else stored[len(sha) :]
    clone = lib.CLONE
    if not (clone / ".git").is_dir():
        raise StepError(
            "config", f"{clone} is not a git checkout (run install-github-publisher.sh)"
        )

    with lib.repo_lock():
        lib.sync_clone()
        fields, rows = lib.read_index(clone / lib.INDEX_REL)
        existing = rows.get(sha, {}).get("status", "")
        if existing.startswith(ALREADY_KNOWN):
            print(f"already known upstream ({existing}), skipping push: {sha}", file=sys.stderr)
            return 3

        archive_rel = lib.archive_rel_path(row)
        dest = clone / archive_rel
        with lib.work_dir(sha) as work:
            built = _load_builder().build(lib.STORE, sha, work, lib.store_passphrase_file(), "7za")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(built["archive"], dest)
            os.chmod(dest, 0o600)  # git records the mode as 100644 regardless

        new = dict.fromkeys(fields, "")
        new.update(
            {
                "sha256": sha,
                "md5": row.get("md5", ""),
                "size_bytes": row.get("size_bytes", ""),
                "kind": row.get("kind", ""),
                "platform": row.get("platform", ""),
                "family": row.get("family", ""),
                "first_seen": row.get("first_seen", ""),
                "source_sensor": row.get("source_sensor", ""),
                "archive": archive_rel,
                "member": f"{sha}{ext}",
                "status": lib.STATUS_REQUESTED,
            }
        )
        rows[sha] = new
        lib.write_index(clone / lib.INDEX_REL, fields, rows)
        commit = lib.commit_and_push(
            f"payloads: request analysis {sha}", [archive_rel, lib.INDEX_REL]
        )

        lib.PENDING_DIR.mkdir(parents=True, exist_ok=True)
        pending = {
            "version": lib.RESULT_VERSION,
            "sha256": sha,
            "commit": commit,
            "requested_at": lib.now(),
            "archive": archive_rel,
            "platform": row.get("platform", ""),
            "family": row.get("family", ""),
        }
        tmp = lib.PENDING_DIR / f".{sha}.pending.tmp"
        tmp.write_text(json.dumps(pending, sort_keys=True))
        tmp.chmod(0o600)
        os.replace(tmp, lib.PENDING_DIR / f"{sha}.pending")
    print(json.dumps({"sha256": sha, "commit": commit, "archive": archive_rel}, sort_keys=True))
    return 0


def decrypt_to(directory: str, sha: str) -> int:
    dest = Path(directory)
    if not dest.is_dir():
        raise StepError("config", f"{directory} is not a directory")
    path = lib.decrypt_store_sample(lib.store_row(sha), dest)
    print(path)
    return 0


def main(argv=None) -> int:
    argv = list(argv or [])
    try:
        if len(argv) == 2 and argv[0] == "--check":
            lib.store_row(argv[1].lower())
            return 0
        if len(argv) == 3 and argv[0] == "--decrypt-to":
            if not lib.HEX64.match(argv[2].lower()):
                raise StepError("input", "sha256 must be 64 lowercase hex characters")
            return decrypt_to(argv[1], argv[2].lower())
        if len(argv) != 1:
            print(__doc__.split("\n\n")[0], file=sys.stderr)
            return 1
        sha = argv[0].lower()
        if not lib.HEX64.match(sha):
            print("sha256 must be 64 lowercase hex characters", file=sys.stderr)
            return 1
        return publish(sha)
    except StepError as e:
        print(f"publish-archive: {e.step}: {e.reason}", file=sys.stderr)
        return 1
    except Exception as e:  # archive builder failures (ArchiveError) and I/O
        print(f"publish-archive: build: {type(e).__name__}: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
