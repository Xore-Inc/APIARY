#!/usr/bin/env python3
"""Networkless, non-executing YARA scanner for hash-addressed captures.

Rules (#4339): the activated upstream feed set when there is one, the image's
own rules otherwise. scripts/upstream-rule-feeds.py builds a release (YARA-Forge,
Elastic, signature-base, ReversingLabs, the image's rules and apiary/custom,
each in its own namespace), compiles it with this image's yara, false-positive
tests it, and switches <feed dir>/current atomically. The scanner resolves
`current` on every pass, so an activation or a rollback takes effect on the
next pass without a restart, and a sample is rescanned when the release it was
scanned with is no longer the active one.

Every match keeps its provenance: `matches` holds the rule names (what the
consumers have always read), `match_details` the namespace, source, author,
licence and upstream version of each from the release's rules-meta.json.
"""

import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

HASH_NAME = re.compile(r"^[0-9a-fA-F]{32,64}$")
ROOTS = [
    Path(value)
    for value in os.getenv(
        "YARA_PAYLOAD_ROOTS", "/payloads/dionaea:/payloads/cowrie:/payloads/scripts"
    ).split(":")
    if value
]
RESULTS = Path(os.getenv("YARA_RESULTS", "/results/results.json"))
FEED_DIR = Path(os.getenv("YARA_FEED_DIR", "/feeds"))
INTERVAL = max(60, int(os.getenv("YARA_SCAN_INTERVAL", "900")))
MAX_BYTES = max(1024, int(os.getenv("YARA_MAX_BYTES", str(64 * 1024 * 1024))))
THREADS = max(1, int(os.getenv("YARA_THREADS", "4")))
MAX_DETAILS = 50


def default_rules() -> Path:
    """index.yar when a corpus has been vendored, the local rules otherwise."""
    index = Path("/rules/index.yar")
    return index if index.is_file() else Path("/rules/honeypot.yar")


BAKED_RULES = Path(os.getenv("YARA_RULES", "")) if os.getenv("YARA_RULES") else default_rules()


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def corpus_sha256(rules: Path) -> str:
    """One hash over every rule file next to `rules` (the baked corpus)."""
    digest = hashlib.sha256()
    root = rules.parent
    try:
        paths = sorted(p for p in root.rglob("*.yar") if p.is_file())
    except OSError:
        return ""
    for path in paths:
        try:
            digest.update(str(path.relative_to(root)).replace(os.sep, "/").encode())
            digest.update(sha256(path).encode())
        except OSError:
            continue
    return digest.hexdigest()


def auto_rules() -> list:
    """Rule names from the vendored upstream/auto/ corpus (broad by construction)."""
    listing = Path("/rules/upstream/AUTO_RULES")
    try:
        return sorted(
            {
                line.strip()
                for line in listing.read_text(encoding="utf-8").splitlines()
                if line.strip()
            }
        )
    except OSError:
        return []


class RuleSet:
    """What this pass scans with: the active feed release, or the baked rules."""

    def __init__(self):
        self.mode = "baked"
        self.version = ""
        self.meta: dict = {}
        self.manifest: dict = {}
        current = FEED_DIR / "current"
        try:
            release = current.resolve(strict=True)
            if not str(release).startswith(str(FEED_DIR.resolve()) + os.sep):
                raise OSError("feed release outside the feed directory")
            compiled = release / "rules.yarc"
            manifest = json.loads((release / "manifest.json").read_text(encoding="utf-8"))
            if compiled.is_file() and manifest.get("version"):
                self.mode = "feed"
                self.path = compiled
                self.release = manifest["version"]
                # A release is <UTC time>-<corpus digest>; the daily build makes
                # a new one even when no rule changed. Results are keyed by the
                # corpus, so an unchanged corpus is not rescanned every day.
                self.version = (
                    "corpus:" + (manifest.get("compiled_sha256") or manifest["version"])[:16]
                )
                self.manifest = manifest
                try:
                    self.meta = json.loads(
                        (release / "rules-meta.json").read_text(encoding="utf-8")
                    )
                except (OSError, ValueError):
                    self.meta = {}
        except (OSError, ValueError):
            pass
        if self.mode == "baked":
            self.path = BAKED_RULES
            self.version = "baked:" + corpus_sha256(BAKED_RULES)[:16]

    def args(self, timeout: int | None = None) -> list:
        # No -a for a --scan-list run: yara 4.5 counts that timeout from the
        # start of the whole list, so every file after the first 30 s came
        # back "scanning timed out" with no matches (seen live 2026-12-04).
        # The batch is bounded by the subprocess timeout instead, and a batch
        # that runs out of time is rescanned file by file with -a.
        base = ["yara", "-e", "-w", "-p", str(THREADS)] + (["-a", str(timeout)] if timeout else [])
        if self.mode == "feed":
            return base + ["-C", str(self.path)]
        return base + [str(self.path)]

    def usable(self) -> bool:
        probe = subprocess.run(
            self.args() + ["/dev/null"], capture_output=True, text=True, timeout=120, check=False
        )
        return probe.returncode in (0, 1)

    def detail(self, key: str) -> dict:
        ns, _, name = key.partition(":")
        row = self.meta.get(key) or {}
        return {
            "rule": name or key,
            "namespace": ns,
            "source": row.get("source", ns),
            "author": row.get("author", ""),
            "license": row.get("license", ""),
            "upstream": row.get("upstream", ""),
            "version": row.get("version", ""),
            "reference": row.get("reference", ""),
        }


def candidates():
    for root in ROOTS:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            try:
                if path.is_file() and not path.is_symlink() and HASH_NAME.fullmatch(path.name):
                    yield path
            except OSError:
                continue


def load_previous() -> dict:
    try:
        return json.loads(RESULTS.read_text(encoding="utf-8")).get("samples", {})
    except (OSError, ValueError, TypeError):
        return {}


def fresh(previous: dict, stat, version: str) -> bool:
    """Never cache failures; rescan when the file or the active release changed."""
    return (
        not previous.get("error")
        and previous.get("size") == stat.st_size
        and previous.get("mtime_ns") == stat.st_mtime_ns
        and previous.get("rules_version") == version
    )


def parse_output(stdout: str, stderr: str) -> tuple[dict, dict]:
    """({path: {namespace:rule, ...}}, {path: error}) of one --scan-list run."""
    hits: dict = {}
    for line in stdout.splitlines():
        key, sep, path = line.partition(" ")
        if sep and key:
            hits.setdefault(path.strip(), set()).add(key)
    errors: dict = {}
    for line in stderr.splitlines():
        m = re.match(r"error scanning (.+?): (.+)$", line.strip())
        if m:
            errors[m.group(1)] = m.group(2)[:500]
    return hits, errors


PER_FILE_TIMEOUT = max(10, int(os.getenv("YARA_FILE_TIMEOUT", "120")))


def scan_one(rules: RuleSet, path) -> tuple[dict, dict]:
    try:
        completed = subprocess.run(
            rules.args(PER_FILE_TIMEOUT) + [str(path)],
            capture_output=True,
            text=True,
            timeout=PER_FILE_TIMEOUT + 60,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {}, {str(path): "yara scan timed out"}
    hits, errors = parse_output(completed.stdout, completed.stderr)
    if completed.returncode not in (0, 1) and not hits and str(path) not in errors:
        errors[str(path)] = (completed.stderr or f"yara exit {completed.returncode}").strip()[:500]
    return hits, errors


def scan_batch(rules: RuleSet, paths: list) -> tuple[dict, dict, str]:
    if not paths:
        return {}, {}, ""
    with tempfile.NamedTemporaryFile("w", dir="/tmp", suffix=".lst", delete=False) as lst:
        lst.write("\n".join(str(p) for p in paths) + "\n")
    try:
        completed = subprocess.run(
            rules.args() + ["--scan-list", lst.name],
            capture_output=True,
            text=True,
            timeout=PER_FILE_TIMEOUT * len(paths),
            check=False,
        )
    except subprocess.TimeoutExpired:
        completed = None
    finally:
        os.unlink(lst.name)
    if completed is None:
        # One slow file must not cost the whole batch its results.
        hits, errors = {}, {}
        for path in paths:
            h, e = scan_one(rules, path)
            hits.update(h)
            errors.update(e)
        return hits, errors, ""
    hits, errors = parse_output(completed.stdout, completed.stderr)
    fatal = ""
    if completed.returncode not in (0, 1) and not hits and not errors:
        fatal = (completed.stderr or f"yara exit {completed.returncode}").strip()[:500]
    return hits, errors, fatal


def scan_all(rules: RuleSet) -> dict:
    previous = load_previous()
    samples, errors, todo = {}, [], []
    # #4042: a hardlink alias (the SHA-256 name next to the MD5 name after a re-key)
    # is the same inode as a file that already has a result. It costs a stat, not a
    # scan: reuse by (device, inode, size, mtime_ns) as well as by name.
    by_inode: dict = {}
    pending_alias: dict = {}
    entries = []
    for path in candidates():
        try:
            stat = path.stat()
        except OSError as error:
            errors.append(f"{path}: {error}")
            continue
        entries.append((path, stat))
    for path, stat in entries:
        prev = previous.get(path.name, previous.get(path.name.lower(), {}))
        if stat.st_size <= MAX_BYTES and fresh(prev, stat, rules.version):
            by_inode.setdefault((stat.st_dev, stat.st_ino), prev)
    for path, stat in entries:
        key = path.name.lower()
        source = path.parts[2] if len(path.parts) > 2 else "payloads"
        prev = previous.get(path.name, previous.get(key, {}))
        if stat.st_size > MAX_BYTES:
            samples[key] = {
                "size": stat.st_size,
                "mtime_ns": stat.st_mtime_ns,
                "matches": [],
                "source": source,
                "rules_version": rules.version,
                "error": f"sample exceeds {MAX_BYTES} byte scan limit",
            }
            continue
        if fresh(prev, stat, rules.version):
            samples[key] = {**prev, "source": source}
            continue
        inode = (stat.st_dev, stat.st_ino)
        alias = by_inode.get(inode)
        if alias is not None and fresh(alias, stat, rules.version):
            samples[key] = {**alias, "source": source}
            continue
        if inode in pending_alias:
            # Same inode as a file queued for scanning this cycle: copy its result after.
            pending_alias[inode].append((key, source))
            continue
        pending_alias[inode] = []
        todo.append((path, stat, key, source))
    for start in range(0, len(todo), 100):
        batch = todo[start : start + 100]
        hits, errs, fatal = scan_batch(rules, [p for p, *_ in batch])
        scanned_at = datetime.now(UTC).isoformat()
        for path, stat, key, source in batch:
            keys = sorted(hits.get(str(path), set()))
            result = {
                "size": stat.st_size,
                "mtime_ns": stat.st_mtime_ns,
                "scanned_at": scanned_at,
                "source": source,
                "rules_version": rules.version,
                "rules_mode": rules.mode,
                "matches": sorted({k.partition(":")[2] or k for k in keys}),
            }
            if rules.mode == "feed" and keys:
                result["match_details"] = [rules.detail(k) for k in keys[:MAX_DETAILS]]
                result["upstream_matches"] = sum(
                    1 for k in keys if not k.startswith(("apiary-local:", "apiary-custom:"))
                )
            err = fatal or errs.get(str(path))
            if err:
                result["error"] = err
            try:
                result["sha256"] = sha256(path)
            except OSError as error:
                result["error"] = str(error)[:500]
            samples[key] = result
            for alias_key, alias_source in pending_alias.get((stat.st_dev, stat.st_ino), []):
                samples[alias_key] = {**result, "source": alias_source}
        # A full rescan takes hours: publish what is done after every batch,
        # with the not-yet-rescanned samples' previous results kept, so the
        # importer and the dashboard never lose a sample meanwhile. That
        # includes the other names of each waiting file (#4882).
        if start + 100 < len(todo):
            pending = {}
            for p, stat, k, src in todo[start + 100 :]:
                if prev := previous.get(p.name, previous.get(k)):
                    pending[k] = {**prev, "source": src}
                for alias_key, alias_source in pending_alias[(stat.st_dev, stat.st_ino)]:
                    if prev := previous.get(alias_key):
                        pending[alias_key] = {**prev, "source": alias_source}
            write_report(build_report(rules, {**pending, **samples}, errors))
    return build_report(rules, samples, errors)


def build_report(rules: RuleSet, samples: dict, errors: list) -> dict:
    report = {
        "version": 2,
        "scanner": "YARA",
        "updated_at": datetime.now(UTC).isoformat(),
        "rules_mode": rules.mode,
        "rules_version": rules.version,
        "auto_rules": auto_rules(),
        "samples": samples,
        "errors": errors[:50],
    }
    if rules.mode == "feed":
        report["rules_sha256"] = rules.manifest.get("compiled_sha256", "")
        report["corpus_sha256"] = rules.manifest.get("compiled_sha256", "")
        report["rules_release_version"] = rules.release
        report["rules_release"] = {
            k: rules.manifest.get(k)
            for k in (
                "version",
                "built_at",
                "yara_version",
                "active",
                "active_total",
                "quarantined",
                "sources",
            )
        }
    else:
        report["rules_sha256"] = sha256(BAKED_RULES)
        report["corpus_sha256"] = corpus_sha256(BAKED_RULES)
    return report


def write_report(report: dict) -> None:
    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    temporary = RESULTS.with_suffix(".tmp")
    temporary.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    temporary.replace(RESULTS)


def main():
    while True:
        rules = RuleSet()
        if rules.mode == "feed" and not rules.usable():
            # A release this yara cannot load (e.g. compiled by another
            # build): scan with the baked rules rather than not at all.
            print(
                json.dumps(
                    {
                        "warning": "active feed release not loadable, using baked rules",
                        "release": rules.version,
                    }
                ),
                flush=True,
            )
            rules = RuleSet.__new__(RuleSet)
            rules.mode, rules.meta, rules.manifest = "baked", {}, {}
            rules.path = BAKED_RULES
            rules.version = "baked:" + corpus_sha256(BAKED_RULES)[:16]
        report = scan_all(rules)
        write_report(report)
        print(
            json.dumps(
                {
                    "updated_at": report["updated_at"],
                    "rules": getattr(rules, "release", rules.version),
                    "samples": len(report["samples"]),
                    "errors": len(report["errors"]),
                }
            ),
            flush=True,
        )
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
