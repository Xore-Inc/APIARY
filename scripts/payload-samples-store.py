#!/usr/bin/env python3
"""Encrypted, sorted store of every deduplicated payload sample (the primary backup).

Each sample is written once as one GPG symmetric file (AES-256), named by its SHA-256 and kept in
the same sorted layout as the public export:

    <dest>/<platform>/<kind>/<family>/<YYYY-MM>/<sha256><ext>.gpg
    <dest>/INDEX.csv

Nothing is written in plaintext: GPG reads the sample from the store and writes only the encrypted
file. Every new file is decrypted again and its SHA-256 is compared with the name before the file
is kept. A failed file is removed and reported, and the run exits non-zero.

Run as root on the store host (the Dionaea store is root-only). Incremental: a sample is skipped when
INDEX.csv already lists it and its encrypted file is present. The destination must be a mount point
with free space, and the passphrase file must be root-only.

Inputs are the same as scripts/export-payload-samples.py (inventory JSON, --store NAME=DIR), plus
--dest, --mount, --passphrase-file and --evidence.
"""

import argparse
import base64
import csv
import datetime as dt
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "export_payload_samples", os.path.join(HERE, "export-payload-samples.py")
)
export = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(export)

INDEX_FIELDS = [
    "sha256",
    "md5",
    "size_bytes",
    "kind",
    "platform",
    "family",
    "verdict",
    "truncated",
    "first_seen",
    "source_sensor",
    "store_path",
    "enc_sha256",
    "verified_utc",
]
CHUNK = 1 << 20


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def gpg_encrypt(src, out_path, passphrase_file):
    cmd = [
        "gpg",
        "--batch",
        "--yes",
        "--quiet",
        "--no-tty",
        "--symmetric",
        "--cipher-algo",
        "AES256",
        "--passphrase-file",
        passphrase_file,
        "--output",
        out_path,
        src,
    ]
    subprocess.run(cmd, check=True)


def gpg_decrypt_sha256(enc_path, passphrase_file):
    """Decrypt to a pipe and hash the plaintext; the plaintext never touches disk."""
    proc = subprocess.Popen(
        [
            "gpg",
            "--batch",
            "--quiet",
            "--no-tty",
            "--decrypt",
            "--passphrase-file",
            passphrase_file,
            enc_path,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    h = hashlib.sha256()
    size = 0
    for block in iter(lambda: proc.stdout.read(CHUNK), b""):
        h.update(block)
        size += len(block)
    proc.stdout.close()
    err = proc.stderr.read().decode("utf-8", "replace")
    proc.stderr.close()
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"gpg decrypt failed ({rc}): {err[-200:]}")
    return h.hexdigest(), size


def check_destination(dest, mount, passphrase_file, min_free_bytes):
    if mount and not os.path.ismount(mount):
        raise SystemExit(f"{mount} is not a mount point; refusing to write")
    if not os.path.isfile(passphrase_file) or os.path.getsize(passphrase_file) == 0:
        raise SystemExit(f"passphrase file {passphrase_file} missing or empty")
    mode = os.stat(passphrase_file).st_mode & 0o777
    if mode & 0o077:
        raise SystemExit(f"passphrase file {passphrase_file} must not be group or world readable")
    os.makedirs(dest, exist_ok=True)
    free = shutil.disk_usage(dest).free
    if free < min_free_bytes:
        raise SystemExit(f"not enough free space at {dest}: {free} < {min_free_bytes}")
    return free


def fetch_es_bytes(worker, es, shas, curlrc="", ca=""):
    """Yield the bytes-mirror docs (dashboard-payload-bytes-v1) for the given hashes.

    Read through the worker container (no published port). Each doc is returned as
    stored; the caller decodes it, checks it against its hash and writes it only to the
    root-only work directory.
    """
    for i in range(0, len(shas), 20):
        chunk = shas[i : i + 20]
        body = {
            "size": 100,
            "_source": ["hash", "size_bytes", "data_base64"],
            "query": {"terms": {"hash": chunk}},
        }
        # #3981: the credential goes to curl on stdin (-K -), never in argv.
        config = ""
        if curlrc and os.path.isfile(curlrc) and os.path.getsize(curlrc):
            with open(curlrc, encoding="utf-8") as fh:
                config = fh.read()
        argv = ["docker", "exec", "-i", worker, "curl"] + (["-K", "-"] if config else [])
        if es.startswith("https:") and ca:
            argv += ["--cacert", ca]
        argv += [
            "-sf",
            "-m",
            "300",
            "-H",
            "Content-Type: application/json",
            f"{es}/dashboard-payload-bytes-v1/_search",
            "-d",
            json.dumps(body),
        ]
        out = subprocess.run(argv, input=config, check=True, capture_output=True, text=True).stdout
        for hit in json.loads(out)["hits"]["hits"]:
            yield hit["_source"]


def verdict_for(sha, yara):
    """The INDEX verdict of one sample, as in export-payload-samples.py (#4461).

    The YARA rule names joined with ";"; "none" when the sample was scanned and
    nothing matched; "" when the YARA index has no result for it (not scanned
    yet, or the run was started without --yara).
    """
    if sha not in yara:
        return ""
    return ";".join(yara[sha]) if yara[sha] else "none"


def apply_verdicts(rows, yara):
    """Set the verdict of every stored row the YARA index knows about.

    A row stored before its scan finished has an empty verdict and gets the
    result on a later run; a rule change moves it. A row the YARA dump does not
    mention keeps what it had. This is also the backfill: the first run after
    the column was added fills every existing row.
    """
    changed = 0
    for sha, row in rows.items():
        verdict = verdict_for(sha, yara)
        if verdict and row.get("verdict") != verdict:
            row["verdict"] = verdict
            changed += 1
    return changed


def load_existing(index_path):
    if not os.path.exists(index_path):
        return {}
    with open(index_path, newline="", encoding="utf-8") as f:
        return {row["sha256"]: row for row in csv.DictReader(f)}


def write_index(index_path, rows):
    tmp = index_path + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=INDEX_FIELDS)
        writer.writeheader()
        for sha in sorted(rows):
            writer.writerow({k: rows[sha].get(k, "") for k in INDEX_FIELDS})
    os.replace(tmp, index_path)


# --- es decoy guard (#4012) ---
def refuse_es_decoy(url):
    """Exit if `url` answers as the multipot decoy, never as the real cluster.

    Port 9200 on the WireGuard side (and public 9200 on the VPS) belongs to the
    multipot Elasticsearch decoy: Elasticsearch 7.17.9, cluster
    `nexusai-logging-prod`. It is meant to fool attackers and it fools tools
    and agents just as well. The real cluster only answers on the apiary-es overlay,
    https://elasticsearch:9200, and wants credentials. The probe sends none, so a
    secured cluster answers 401 and passes; only an open endpoint that
    announces the decoy's banner is refused. The decoy is plain HTTP, so an https
    URL is never probed (no certificate checks to bypass). Copy kept identical in every
    script that takes an ES URL (scripts/tests/test_4012_es_decoy_guard.py).
    """
    import json as _json
    import urllib.parse as _up
    import urllib.request as _rq

    parts = _up.urlsplit(url)
    if parts.scheme != "http":
        return  # the decoy is plain HTTP; the real cluster and its shim are https
    host = parts.netloc.rsplit("@", 1)[-1]  # urllib cannot carry userinfo; never log or send it
    try:
        with _rq.urlopen(f"http://{host}/", timeout=5) as resp:
            doc = _json.load(resp)
    except Exception:  # noqa: BLE001 -- unreachable, 401, not JSON: not the decoy
        return
    version = doc.get("version") if isinstance(doc, dict) else None
    number = version.get("number") if isinstance(version, dict) else None
    if number == "7.17.9" or (
        isinstance(doc, dict) and doc.get("cluster_name") == "nexusai-logging-prod"
    ):
        raise SystemExit(
            f"refusing {host}: it answers as Elasticsearch 7.17.9, cluster 'nexusai-logging-prod', "
            "which is the multipot decoy (#4012), not the real cluster. The real cluster is only "
            "reached on the apiary-es overlay, https://elasticsearch:9200, with credentials "
            "(docs/elasticsearch-security.md)."
        )


# --- end es decoy guard ---


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--inventory", required=True)
    ap.add_argument("--store", action="append", required=True, metavar="NAME=DIR")
    ap.add_argument("--yara")
    ap.add_argument(
        "--dest", required=True, help="store root, e.g. /mnt/usb-recovery/apiary-payload-samples"
    )
    ap.add_argument(
        "--mount",
        default="/mnt/usb-recovery",
        help="must be a mount point ('' to skip, tests only)",
    )
    ap.add_argument("--passphrase-file", default="/etc/apiary-payload-store-v2.pass")
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--min-free-gb", type=float, default=20.0)
    ap.add_argument("--limit", type=int, default=0, help="store at most N new samples (testing)")
    ap.add_argument(
        "--work", default="", help="root-only scratch dir (tmpfs) for bytes recovered from ES"
    )
    ap.add_argument("--es-worker", default="", help="container to read the bytes mirror through")
    ap.add_argument(
        "--es-curlrc", default="", help="root 0600 curl config with the ES user (#3981)"
    )
    ap.add_argument(
        "--es-ca", default="", help="CA path inside the worker for an https --es (#3981)"
    )
    ap.add_argument("--es", default="http://elasticsearch:9200")
    args = ap.parse_args(argv)
    refuse_es_decoy(args.es)
    if args.es_worker and not args.work:
        ap.error("--es-worker needs --work (a root-only scratch dir)")

    stores = []
    for spec in args.store:
        name, _, directory = spec.partition("=")
        stores.append((name, directory))

    inventory = export.load_inventory(args.inventory)
    # A malformed --yara file fails the run. The verdicts go into the INDEX (#4461).
    yara = export.load_yara(args.yara)
    index_path = os.path.join(args.dest, "INDEX.csv")
    check_destination(
        args.dest, args.mount, args.passphrase_file, int(args.min_free_gb * (1 << 30))
    )
    rows = load_existing(index_path)
    verdicts_updated = apply_verdicts(rows, yara)

    on_disk, raw_files = export.scan_stores(stores, set(inventory))
    stored, skipped, failed, missing = 0, 0, [], []
    new_rows = {}
    # Samples no store directory holds any more, but the bytes mirror in ES still does.
    # Each one is decoded, checked against its hash and size, and written to the
    # root-only work dir (tmpfs) as if it had been found on disk.
    recovered = []
    needed = [
        sha
        for sha in sorted(inventory)
        if sha not in on_disk
        and not (sha in rows and os.path.exists(os.path.join(args.dest, rows[sha]["store_path"])))
    ]
    if args.es_worker and needed:
        wanted = set(needed)
        for doc in fetch_es_bytes(args.es_worker, args.es, needed, args.es_curlrc, args.es_ca):
            sha = doc.get("hash", "")
            if sha not in wanted or sha in on_disk:
                continue
            data = base64.b64decode(doc.get("data_base64") or "")
            if len(data) != int(inventory[sha]["Size"]) or len(data) != int(
                doc.get("size_bytes") or -1
            ):
                print(f"bytes mirror size mismatch, not used: {sha}", file=sys.stderr)
                continue
            if hashlib.sha256(data).hexdigest() != sha:
                print(f"bytes mirror sha256 mismatch, not used: {sha}", file=sys.stderr)
                continue
            path = os.path.join(args.work, sha + ".es")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            on_disk[sha] = {
                "path": path,
                "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
                "size": len(data),
                "source": "es-bytes",
                "copies": 1,
            }
            recovered.append(sha)
            del data
    for sha, src in sorted(inventory.items()):
        if sha in rows and os.path.exists(os.path.join(args.dest, rows[sha]["store_path"])):
            skipped += 1
            continue
        rec = on_disk.get(sha)
        if rec is None or not os.path.isfile(rec["path"]):
            # Gone from every store and the bytes mirror, or removed since the scan.
            # Logged and listed; it never fails the run.
            if rec is not None:
                print(f"vanished before storing, skipped: {rec['path']}", file=sys.stderr)
            missing.append(
                {
                    "sha256": sha,
                    "truncated": bool(src.get("Truncated")),
                    "sources": src.get("Sources") or [],
                }
            )
            continue
        if rec["size"] != int(src["Size"]):
            raise SystemExit(f"size mismatch for {sha}")
        kind_code = src.get("KindCode", "binary")
        if kind_code == "pe-dll":
            is_dll = export.pe_is_dll(rec["path"])
            kind_dir, ext = (
                ("binary", ".bin")
                if is_dll is None
                else (("dll", ".dll") if is_dll else ("exe", ".exe"))
            )
        else:
            kind_dir, ext = export.KIND_DIR.get(kind_code, ("binary", ".bin"))
        platform_dir = export.PLATFORM_DIR.get(src.get("Platform", "Unknown"), "unknown")
        month = (src.get("MtimeUTC") or "")[:7] or "unknown"
        rel = os.path.join(platform_dir, kind_dir, "unknown", month, sha + ext + ".gpg")
        out_path = os.path.join(args.dest, rel)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        part = out_path + ".partial"
        if os.path.exists(part):
            os.remove(part)
        try:
            gpg_encrypt(rec["path"], part, args.passphrase_file)
            got, size = gpg_decrypt_sha256(part, args.passphrase_file)
            if got != sha or size != rec["size"]:
                raise RuntimeError(f"verify mismatch: got {got} size {size}")
            enc_sha = sha256_file(part)
            os.replace(part, out_path)
        except Exception as exc:  # keep going, report, and never keep a bad file
            if os.path.exists(part):
                os.remove(part)
            if rec["source"] != "es-bytes" and not os.path.exists(rec["path"]):
                # The sensor removed the source while gpg was reading it: a missing
                # sample, not a store failure.
                print(f"vanished while storing, skipped: {rec['path']}", file=sys.stderr)
                missing.append(
                    {
                        "sha256": sha,
                        "truncated": bool(src.get("Truncated")),
                        "sources": src.get("Sources") or [],
                    }
                )
                continue
            failed.append({"sha256": sha, "error": str(exc)[:300]})
            continue
        finally:
            if rec["source"] == "es-bytes" and os.path.exists(rec["path"]):
                os.remove(rec["path"])  # scratch copy, never kept
        new_rows[sha] = {
            "sha256": sha,
            "md5": src.get("md5") or rec["md5"],
            "size_bytes": rec["size"],
            "kind": kind_dir,
            "platform": platform_dir,
            "family": "unknown",
            "verdict": verdict_for(sha, yara),
            "truncated": "true" if src.get("Truncated") else "false",
            "first_seen": (src.get("MtimeUTC") or "")[:10],
            "source_sensor": (src.get("Sources") or [""])[0],
            "store_path": rel,
            "enc_sha256": enc_sha,
            "verified_utc": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        stored += 1
        if stored % 200 == 0:
            rows.update(new_rows)
            new_rows = {}
            write_index(index_path, rows)
        if args.limit and stored >= args.limit:
            break

    rows.update(new_rows)
    write_index(index_path, rows)
    os.makedirs(args.evidence, exist_ok=True)
    summary = {
        "inventory_items": len(inventory),
        "raw_files_per_store": dict(raw_files),
        "already_stored": skipped,
        "stored_new": stored,
        "failed": len(failed),
        "missing_on_disk": len(missing),
        # A truncated capture (cowrie's temp download of an aborted transfer)
        # can be cleaned up by the sensor after the inventory saw it. That is
        # expected and does not fail the run; a complete capture that is gone
        # does. The hashes are in store-missing.json either way.
        "missing_truncated": sum(1 for m in missing if m["truncated"]),
        "missing_complete": sum(1 for m in missing if not m["truncated"]),
        "recovered_from_es_bytes": recovered,
        "index_rows_total": len(rows),
        "verdicts_updated": verdicts_updated,
        "truncated_rows_total": sum(1 for r in rows.values() if r.get("truncated") == "true"),
        "run_utc": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    with open(os.path.join(args.evidence, "store-summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    for name, items in (("store-failures.json", failed), ("store-missing.json", missing)):
        path = os.path.join(args.evidence, name)
        if items:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(items, f, indent=2)
        elif os.path.exists(path):
            os.remove(path)  # a stale list from an earlier run would mislead
    json.dump(summary, sys.stdout, indent=2)
    sys.stdout.write("\n")
    for m in missing:
        kind = "truncated capture, expected" if m["truncated"] else "MISSING"
        print(
            f"missing on disk ({kind}): {m['sha256']} from {','.join(m['sources']) or '?'}",
            file=sys.stderr,
        )
    # Only a failed encrypt/verify fails the run. A sample that is gone is logged and listed.
    return 1 if failed else 0


def restore_test(dest, sha, passphrase_file, evidence):
    """Decrypt one stored sample to a pipe, hash it, and compare with its name. Writes a proof JSON."""
    rows = load_existing(os.path.join(dest, "INDEX.csv"))
    row = rows.get(sha)
    if not row:
        raise SystemExit(f"{sha} not in INDEX.csv")
    enc = os.path.join(dest, row["store_path"])
    got, size = gpg_decrypt_sha256(enc, passphrase_file)
    proof = {
        "sha256_expected": sha,
        "sha256_restored": got,
        "match": got == sha,
        "size_restored": size,
        "size_index": int(row["size_bytes"]),
        "store_path": row["store_path"],
        "enc_sha256_matches_index": sha256_file(enc) == row["enc_sha256"],
        "run_utc": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    os.makedirs(evidence, exist_ok=True)
    with open(os.path.join(evidence, f"restore-{sha}.json"), "w", encoding="utf-8") as f:
        json.dump(proof, f, indent=2)
    print(json.dumps(proof, indent=2))
    return (
        0
        if proof["match"]
        and proof["size_restored"] == proof["size_index"]
        and proof["enc_sha256_matches_index"]
        else 1
    )


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "restore-test":
        p = argparse.ArgumentParser(prog="payload-samples-store.py restore-test")
        p.add_argument("restore-test")
        p.add_argument("--dest", required=True)
        p.add_argument("--sha256", required=True)
        p.add_argument("--passphrase-file", default="/etc/apiary-payload-store-v2.pass")
        p.add_argument("--evidence", required=True)
        a = p.parse_args()
        sys.exit(restore_test(a.dest, a.sha256, a.passphrase_file, a.evidence))
    sys.exit(main())
