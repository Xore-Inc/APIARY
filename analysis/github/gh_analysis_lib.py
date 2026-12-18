"""Shared helpers for the on-demand GitHub analysis of a stored payload (#4141).

Stdlib only, like the other host-side publisher scripts. Used by publish-archive.py,
generate-rules.py and collect-artifacts.py.

Rules this module keeps:
  - The store passphrase path is read at runtime from the store sync script's own default
    (PAYLOAD_STORE_PASSFILE overrides it). It is never hardcoded here.
  - The GitHub token is read from GH_PAT (the env file). It is never printed, logged or put
    on a command line. Git and HTTP auth go through an askpass helper that reads GH_PAT from
    its environment.
  - Plaintext samples only ever live under WORK_ROOT (tmpfs under /run), mode 0700, and are
    removed when the step that needed them finishes.
  - Commits use the existing project identity and carry no AI attribution.
"""

from __future__ import annotations

import csv
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

REPO = os.environ.get("GITHUB_REPO", "Xore/Honeypot")
CLONE = Path(os.environ.get("GITHUB_CLONE", "/var/lib/honeypot-github/repo"))
STORE = Path(os.environ.get("PAYLOAD_STORE_DEST", "/mnt/usb-recovery/apiary-payload-samples"))
SYNC_SCRIPT = Path(
    os.environ.get(
        "PAYLOAD_STORE_SYNC",
        "/usr/local/libexec/apiary-payload-store/payload-samples-store-sync.sh",
    )
)
WORK_ROOT = Path(os.environ.get("GH_ANALYSIS_WORK_ROOT", "/run/honeypot-github-work"))
RESULTS_DIR = Path(
    os.environ.get("GITHUB_ANALYSIS_RESULTS_DIR", "/var/lib/honeypot-github/results")
)
PENDING_DIR = Path(
    os.environ.get("GITHUB_ANALYSIS_PENDING_DIR", "/var/lib/honeypot-github/pending")
)
API_BASE = f"https://api.github.com/repos/{REPO}"

# The archive password is read from PAYLOAD_ARCHIVE_PASSWORD (build-sample-archive.py).
AUTHOR_NAME = "Xore"
AUTHOR_EMAIL = "Xore@users.noreply.github.com"
RESULT_VERSION = 2

STATUS_REQUESTED = "analysis requested"
STATUS_DONE = "analysed, rules generated, archive removed"
INDEX_REL = "payloads/INDEX.csv"

HEX64 = re.compile(r"^[0-9a-f]{64}$")


class StepError(RuntimeError):
    """A pipeline step failed. `step` names it for the status and the dashboard."""

    def __init__(self, step: str, reason: str):
        super().__init__(f"{step}: {reason}")
        self.step = step
        self.reason = reason


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def month_of(first_seen: str) -> str:
    return (first_seen or "")[:7] or "unknown"


def archive_rel_path(row: dict) -> str:
    """payloads/<platform>/<kind>/<family>/<YYYY-MM>/<sha256>.7z (the sorted layout)."""
    sha = row["sha256"]
    return "/".join(
        [
            "payloads",
            row["platform"],
            row["kind"],
            row["family"],
            month_of(row.get("first_seen", "")),
            f"{sha}.7z",
        ]
    )


def rules_rel_path(row: dict) -> str:
    return f"rules/yara/{row['family'] or 'unknown'}/{row['sha256']}.yar"


def store_passphrase_file() -> Path:
    """The store passphrase path, from the env override or the store sync script's default."""
    override = os.environ.get("PAYLOAD_STORE_PASSFILE")
    if override:
        return Path(override)
    text = SYNC_SCRIPT.read_text(encoding="utf-8")
    m = re.search(r"^PASS=\$\{PAYLOAD_STORE_PASSFILE:-([^}]+)\}", text, re.M)
    if not m:
        raise StepError("config", f"no PASS default found in {SYNC_SCRIPT}")
    return Path(m.group(1))


def store_row(sha256: str) -> dict:
    index = STORE / "INDEX.csv"
    with index.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("sha256", "").lower() == sha256:
                return row
    raise StepError("store", f"{sha256} is not in the store index")


def decrypt_store_sample(row: dict, dest_dir: Path) -> Path:
    """Decrypt one store sample into dest_dir (a tmpfs work dir), verify its SHA-256, return the path."""
    enc = STORE / row["store_path"]
    out = dest_dir / "sample.bin"
    subprocess.run(
        [
            "gpg",
            "--batch",
            "--quiet",
            "--no-tty",
            "--decrypt",
            "--passphrase-file",
            str(store_passphrase_file()),
            "--output",
            str(out),
            str(enc),
        ],
        check=True,
        timeout=900,
    )
    os.chmod(out, 0o600)
    if sha256_file(out) != row["sha256"]:
        out.unlink(missing_ok=True)
        raise StepError("store", "decrypted sample does not match its SHA-256")
    return out


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


@contextmanager
def work_dir(sha256: str):
    """A fresh 0700 work dir under WORK_ROOT, removed on exit (plaintext never outlives it)."""
    WORK_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(prefix=f"{sha256[:12]}-", dir=WORK_ROOT))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


# --- GitHub token plumbing -------------------------------------------------


def _token() -> str:
    token = os.environ.get("GH_PAT", "")
    if not token:
        raise StepError("config", "GH_PAT is not set in the environment file")
    return token


@contextmanager
def askpass():
    """A one-shot askpass helper. It prints GH_PAT from its environment, so the token is never in argv."""
    fd, path = tempfile.mkstemp(prefix="gh-askpass-", dir=WORK_ROOT if WORK_ROOT.exists() else None)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(
                '#!/bin/sh\ncase "$1" in *Username*) echo x-access-token ;;'
                ' *) printf "%s\\n" "$GH_PAT" ;; esac\n'
            )
        os.chmod(path, stat.S_IRWXU)
        yield path
    finally:
        Path(path).unlink(missing_ok=True)


def git(
    args: list, cwd: Path = CLONE, check: bool = True, timeout: int = 300
) -> subprocess.CompletedProcess:
    """Run git in the clone with GH_PAT available through askpass for remote operations."""
    with askpass() as helper:
        env = dict(os.environ, GIT_ASKPASS=helper, GIT_TERMINAL_PROMPT="0", GH_PAT=_token())
        return subprocess.run(
            ["git", "-C", str(cwd), *args],
            env=env,
            check=check,
            timeout=timeout,
            capture_output=True,
            text=True,
        )


def git_identity(*args: str) -> list:
    return ["-c", f"user.name={AUTHOR_NAME}", "-c", f"user.email={AUTHOR_EMAIL}", *args]


REPO_LOCK = Path(os.environ.get("GH_ANALYSIS_REPO_LOCK", "/run/lock/honeypot-github-repo.lock"))


@contextmanager
def repo_lock():
    """Serialises every write to the clone (publish and finalise), so one step never resets another's work."""
    REPO_LOCK.parent.mkdir(parents=True, exist_ok=True)
    with REPO_LOCK.open("w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def sync_clone() -> str:
    """Fresh checkout of origin/main. Re-run before every step that writes to the repo."""
    git(["fetch", "--quiet", "origin"])
    git(["reset", "--quiet", "--hard", "origin/main"])
    return git(["rev-parse", "HEAD"], check=True).stdout.strip()


def commit_and_push(message: str, paths: list) -> str:
    git(["add", "--", *paths])
    git([*git_identity("commit", "--quiet", "-m", message)])
    git(["push", "--quiet", "origin", "HEAD:main"], timeout=300)
    return git(["rev-parse", "HEAD"]).stdout.strip()


def api_request(
    path: str, data: bytes | None = None, accept: str = "application/vnd.github+json"
) -> bytes:
    req = urllib.request.Request(f"{API_BASE}{path}" if path.startswith("/") else path, data=data)
    req.add_header("Accept", accept)
    req.add_header("Authorization", f"Bearer {_token()}")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        raise StepError("github-api", f"{path.split('?')[0]} -> HTTP {e.code}") from e
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise StepError("github-api", f"{path.split('?')[0]} -> {e}") from e


def api_json(path: str) -> dict:
    return json.loads(api_request(path))


# --- payloads/INDEX.csv in the clone ---------------------------------------


def read_index(path: Path) -> tuple:
    with path.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        return list(reader.fieldnames or []), {r["sha256"]: r for r in reader}


def write_index(path: Path, fields: list, rows: dict) -> None:
    tmp = path.with_suffix(".csv.tmp")
    with tmp.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for sha in sorted(rows):
            w.writerow({k: rows[sha].get(k, "") for k in fields})
    os.replace(tmp, path)


# --- results for the dashboard (APIARY results dir, read by the importer) ---


def write_result(sha256: str, payload: dict) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    final = RESULTS_DIR / f"{sha256}.json"
    tmp = RESULTS_DIR / f".{sha256}.json.tmp"
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True))
    tmp.chmod(0o600)
    os.replace(tmp, final)


def verdict_level(malicious: int) -> str:
    if malicious >= 10:
        return "high"
    if malicious >= 3:
        return "medium"
    if malicious >= 1:
        return "low"
    return "clean"
