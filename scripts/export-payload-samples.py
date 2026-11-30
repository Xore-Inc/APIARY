#!/usr/bin/env python3
"""Export deduplicated payload samples into a sorted, password-protected layout.

Reads the payload inventory (exported from the search index as JSON), hashes the
on-disk stores it names, and writes archives plus an index into a repository
checkout. Nothing is executed: files are only read, hashed, copied and packed.

Inputs
  --inventory PATH     ES _search JSON of the inventory index (hits.hits[]._source)
  --store NAME=DIR     on-disk store for inventory source NAME (repeatable)
  --yara PATH          optional ES _search JSON of the YARA analysis index (verdicts)
  --exclude-sha PATH   optional file of sha256 values already in the repository
  --repo DIR           repository checkout; receives payloads/ (archives, INDEX.csv, README.md)
  --evidence DIR       evidence directory (manifest, excluded list, summary)
  --staging DIR        scratch directory for plaintext copies (created 0700, removed after packing)
  --archive-limit-mb   maximum size of one archive (default 90; GitHub file limit is 100 MB)
  --password           7z password (default: the research convention, taken from --password or env)

Behaviour
  * Dedup is by content SHA-256. Truncated captures are excluded. Samples already
    present in --exclude-sha or in the existing payloads/INDEX.csv are skipped.
  * Layout: payloads/<platform>/<kind>/<family>/<YYYY-MM>/part-NN.7z, with members
    named <sha256><ext> inside the archive. Family is "unknown" unless known.
  * Archives are 7z with AES-256 and encrypted headers (7za -mhe=on).
  * Incremental: existing parts are never rewritten; new samples get the next part number.
  * Writes payloads/INDEX.csv and payloads/README.md (regenerated from the full index).
"""
import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections import Counter, defaultdict

PLATFORM_DIR = {"Windows": "windows", "Linux": "linux", "Cross-platform": "cross-platform", "Unknown": "unknown"}
KIND_DIR = {
    "pe-dll": None,  # refined from the PE header: dll or exe
    "elf-exe": ("elf", ".elf"),
    "shell": ("shell", ".sh"),
    "python": ("python", ".py"),
    "php": ("php", ".php"),
    "powershell": ("powershell", ".ps1"),
    "zip": ("archive", ".zip"),
    "text": ("text", ".txt"),
    "binary": ("binary", ".bin"),
}
INDEX_FIELDS = [
    "sha256", "md5", "size_bytes", "kind", "platform", "family", "verdict",
    "first_seen", "source_sensor", "archive", "member",
]
CHUNK = 1 << 20


def hash_file(path):
    h256, h5 = hashlib.sha256(), hashlib.md5()
    size = 0
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h256.update(b)
            h5.update(b)
            size += len(b)
    return h256.hexdigest(), h5.hexdigest(), size


def pe_is_dll(path):
    with open(path, "rb") as f:
        if f.read(2) != b"MZ":
            return None
        f.seek(0x3C)
        off = int.from_bytes(f.read(4), "little")
        f.seek(off)
        pe = f.read(24)
    if pe[:4] != b"PE\0\0":
        return None
    characteristics = int.from_bytes(pe[22:24], "little")
    return bool(characteristics & 0x2000)


def load_inventory(path):
    with open(path, encoding="utf-8") as f:
        hits = json.load(f)["hits"]["hits"]
    items = {}
    for hit in hits:
        src = hit["_source"]
        sha = src["sha256"].lower()
        items[sha] = src
    return items


def load_yara(path):
    if not path:
        return {}
    with open(path, encoding="utf-8") as f:
        hits = json.load(f)["hits"]["hits"]
    out = {}
    for hit in hits:
        src = hit["_source"]
        sha = (src.get("file", {}).get("hash", {}) or {}).get("sha256")
        matches = (src.get("yara") or {}).get("matches") or []
        if sha:
            out[sha.lower()] = matches
    return out


def load_existing_index(repo):
    path = os.path.join(repo, "payloads", "INDEX.csv")
    if not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def scan_stores(stores, wanted):
    """Hash every regular file in each store. Returns sha -> record for wanted hashes."""
    on_disk = {}
    raw_files = Counter()
    for name, directory in stores:
        for entry in os.scandir(directory):
            if not entry.is_file(follow_symlinks=False):
                continue
            raw_files[name] += 1
            sha, md5, size = hash_file(entry.path)
            if sha not in wanted:
                continue
            if sha not in on_disk:
                on_disk[sha] = {"path": entry.path, "md5": md5, "size": size, "source": name, "copies": 1}
            else:
                on_disk[sha]["copies"] += 1
    return on_disk, raw_files


def build_plan(inventory, on_disk, existing, exclude, yara, allow_missing):
    existing_sha = {row["sha256"] for row in existing}
    plan, excluded, missing = [], [], []
    for sha, src in sorted(inventory.items()):
        if sha in existing_sha:
            excluded.append((sha, "already_in_index", src.get("Sources", [""])[0]))
            continue
        if sha in exclude:
            excluded.append((sha, "already_in_repo", src.get("Sources", [""])[0]))
            continue
        if src.get("Truncated"):
            excluded.append((sha, "truncated_capture", src.get("Sources", [""])[0]))
            continue
        rec = on_disk.get(sha)
        if rec is None:
            missing.append(sha)
            continue
        if rec["size"] != int(src["Size"]):
            raise SystemExit(f"size mismatch for {sha}: disk {rec['size']} inventory {src['Size']}")
        kind_code = src.get("KindCode", "binary")
        if kind_code == "pe-dll":
            is_dll = pe_is_dll(rec["path"])
            if is_dll is None:
                kind_dir, ext = "binary", ".bin"
            else:
                kind_dir, ext = ("dll", ".dll") if is_dll else ("exe", ".exe")
        else:
            mapped = KIND_DIR.get(kind_code, ("binary", ".bin"))
            kind_dir, ext = mapped
        platform_dir = PLATFORM_DIR.get(src.get("Platform", "Unknown"), "unknown")
        month = (src.get("MtimeUTC") or "")[:7] or "unknown"
        plan.append({
            "sha256": sha,
            "md5": src.get("md5") or rec["md5"],
            "size_bytes": rec["size"],
            "kind": kind_dir,
            "platform": platform_dir,
            "family": "unknown",
            "verdict": ";".join(yara[sha]) if sha in yara and yara[sha] else ("none" if sha in yara else ""),
            "first_seen": (src.get("MtimeUTC") or "")[:10],
            "source_sensor": (src.get("Sources") or [""])[0],
            "leaf": f"payloads/{platform_dir}/{kind_dir}/unknown/{month}",
            "ext": ext,
            "month": month,
            "disk_path": rec["path"],
        })
    if missing and not allow_missing:
        raise SystemExit(f"{len(missing)} inventory items not found on disk, first: {missing[0]}")
    return plan, excluded, missing


def leaf_rel(leaf):
    """Path inside an archive: the leaf without the repository's payloads/ prefix."""
    return leaf[len("payloads/"):]


def sevenz(args, cwd, listfile, out_path, password):
    cmd = ["7za", "a", "-t7z", "-m0=lzma2", "-mx=9", "-mhe=on", "-mhc=on",
           f"-p{password}", "-mmt=on", "-y", out_path, f"@{listfile}"]
    subprocess.run(cmd, cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def pack_leaf(leaf_items, repo, staging, limit_bytes, password):
    """Pack one leaf directory into part-NN.7z archives under the limit. Returns archive rows."""
    leaf = leaf_items[0]["leaf"]
    target_dir = os.path.join(repo, leaf)
    os.makedirs(target_dir, exist_ok=True)
    existing_parts = [f for f in os.listdir(target_dir) if f.startswith("part-") and f.endswith(".7z")]
    part_no = len(existing_parts) + 1
    rows = []
    pos = 0
    budget = 400 * (1 << 20)
    while pos < len(leaf_items):
        # Pick a chunk by raw size budget, then shrink the budget until the archive fits.
        while True:
            chunk, raw = [], 0
            i = pos
            while i < len(leaf_items) and (raw + leaf_items[i]["size_bytes"] <= budget or not chunk):
                chunk.append(leaf_items[i])
                raw += leaf_items[i]["size_bytes"]
                i += 1
            name = f"part-{part_no:02d}.7z"
            out_path = os.path.join(target_dir, name)
            listfile = os.path.join(staging, f".list-{part_no}.txt")
            with open(listfile, "w", encoding="utf-8") as lf:
                for item in chunk:
                    lf.write(f"{leaf_rel(leaf)}/{item['sha256']}{item['ext']}\n")
            if os.path.exists(out_path):
                os.remove(out_path)
            sevenz(None, staging, listfile, out_path, password)
            size = os.path.getsize(out_path)
            os.remove(listfile)
            if size <= limit_bytes:
                break
            if len(chunk) == 1:
                raise SystemExit(f"single sample archive exceeds limit: {chunk[0]['sha256']}")
            os.remove(out_path)
            budget = max(int(raw * (limit_bytes / size) * 0.9), chunk[0]["size_bytes"])
        for item in chunk:
            rows.append({**{k: item[k] for k in INDEX_FIELDS if k not in ("archive", "member")},
                         "archive": f"{leaf}/{name}",
                         "member": f"{leaf_rel(leaf)}/{item['sha256']}{item['ext']}"})
        pos += len(chunk)
        part_no += 1
    return rows


def write_index(repo, rows):
    rows = sorted(rows, key=lambda r: (r["archive"], r["sha256"]))
    path = os.path.join(repo, "payloads", "INDEX.csv")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=INDEX_FIELDS)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in INDEX_FIELDS})
    return rows


def write_readme(repo, rows, generated):
    archives = defaultdict(lambda: {"members": 0, "bytes": 0})
    archive_size = {}
    for row in rows:
        archives[row["archive"]]["members"] += 1
        archives[row["archive"]]["bytes"] += int(row["size_bytes"])
    for arch in archives:
        p = os.path.join(repo, arch)
        archive_size[arch] = os.path.getsize(p) if os.path.exists(p) else 0
    kinds = Counter((r["platform"], r["kind"]) for r in rows)
    lines = [
        "# Payload samples (password-protected)",
        "",
        "Malware samples captured by the honeypot. Every sample is inside a 7z archive with",
        "AES-256 encryption and encrypted headers. The archive password is **`infected`**",
        "(research convention). Do not execute any sample. Scan statically only.",
        "",
        "## Unpack",
        "",
        "```bash",
        "7z x -pinfected payloads/<platform>/<kind>/<family>/<YYYY-MM>/part-NN.7z -o<dest>",
        "```",
        "",
        "Members are named by content: `<sha256><ext>`. The directory layout inside an archive",
        "is `<platform>/<kind>/<family>/<YYYY-MM>/`, the same as the path above.",
        "",
        "## Layout",
        "",
        "```",
        "payloads/<platform>/<kind>/<family>/<YYYY-MM>/part-NN.7z",
        "```",
        "",
        "- platform: windows, linux, cross-platform, unknown",
        "- kind: dll, exe, elf, shell, python, php, powershell, archive, text, binary",
        "- family: `unknown` unless a family is attributed (none yet)",
        "- YYYY-MM: month of the file's modification time in the capture store (UTC)",
        "",
        "## Index",
        "",
        "`payloads/INDEX.csv` has one row per sample:",
        "",
        "| column | meaning |",
        "|---|---|",
        "| sha256 / md5 | content hashes (md5 may be empty if not recorded) |",
        "| size_bytes | size of the sample |",
        "| kind, platform, family | layout keys (see above) |",
        "| verdict | YARA rule names from the local ruleset; `none` = scanned, no match; empty = not scanned |",
        "| first_seen | date of the file's modification time in the capture store (UTC), not the first sensor event |",
        "| source_sensor | capture source (dionaea, cowrie, zeek-proxy-extract) |",
        "| archive / member | archive path in this repository and the member name inside it |",
        "",
        f"Samples in index: **{len(rows)}**. Archives: **{len(archives)}**. Generated {generated}.",
        "",
        "## Totals by platform and kind",
        "",
        "| platform | kind | samples |",
        "|---|---|---:|",
    ]
    for (platform, kind), n in sorted(kinds.items()):
        lines.append(f"| {platform} | {kind} | {n} |")
    lines += ["", "## Archives", "", "| archive | samples | archive bytes |", "|---|---:|---:|"]
    for arch in sorted(archives):
        lines.append(f"| `{arch}` | {archives[arch]['members']} | {archive_size[arch]} |")
    lines += [
        "",
        "## Exclusions",
        "",
        "- Truncated captures (the store kept a partial file) are not exported.",
        "- Samples already present in this repository are not exported again.",
        "",
        "## Scanning",
        "",
        "`.github/workflows/payload-static-scan.yml` unpacks each archive on the runner with the",
        "password above and runs YARA, ClamAV, capa and FLOSS statically. It attaches JSON and",
        "markdown reports as a workflow artifact. Unpacked files are never uploaded.",
        "",
    ]
    path = os.path.join(repo, "payloads", "README.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inventory", required=True)
    ap.add_argument("--store", action="append", required=True, metavar="NAME=DIR")
    ap.add_argument("--yara")
    ap.add_argument("--exclude-sha")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--staging", required=True)
    ap.add_argument("--archive-limit-mb", type=int, default=90)
    ap.add_argument("--password", default=os.environ.get("PAYLOAD_ARCHIVE_PASSWORD", "infected"))
    ap.add_argument("--max-samples", type=int, default=0, help="pack at most N new samples (batches)")
    ap.add_argument("--allow-missing", action="store_true")
    ap.add_argument("--keep-staging", action="store_true")
    args = ap.parse_args(argv)

    stores = []
    for spec in args.store:
        name, _, directory = spec.partition("=")
        stores.append((name, directory))

    inventory = load_inventory(args.inventory)
    yara = load_yara(args.yara)
    exclude = set()
    if args.exclude_sha:
        with open(args.exclude_sha, encoding="utf-8") as f:
            exclude = {line.strip().lower() for line in f if line.strip()}
    existing = load_existing_index(args.repo)

    on_disk, raw_files = scan_stores(stores, set(inventory))
    plan, excluded, missing = build_plan(inventory, on_disk, existing, exclude, yara, args.allow_missing)
    if args.max_samples:
        plan = plan[: args.max_samples]

    os.makedirs(args.evidence, exist_ok=True)
    with open(os.path.join(args.evidence, "excluded.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["sha256", "reason", "source_sensor"])
        w.writerows(excluded)

    os.makedirs(args.staging, mode=0o700, exist_ok=True)
    os.makedirs(args.repo, exist_ok=True)
    limit = args.archive_limit_mb * (1 << 20)
    new_rows = []
    by_leaf = defaultdict(list)
    for item in plan:
        by_leaf[item["leaf"]].append(item)
    for leaf in sorted(by_leaf):
        items = sorted(by_leaf[leaf], key=lambda x: x["sha256"])
        stage_dir = os.path.join(args.staging, leaf_rel(leaf))
        os.makedirs(stage_dir, exist_ok=True)
        for item in items:
            shutil.copyfile(item["disk_path"], os.path.join(stage_dir, item["sha256"] + item["ext"]))
        new_rows.extend(pack_leaf(items, args.repo, args.staging, limit, args.password))
        shutil.rmtree(stage_dir, ignore_errors=True)

    all_rows = existing + [
        {k: r[k] for k in INDEX_FIELDS} for r in new_rows
    ]
    all_rows = write_index(args.repo, all_rows)
    generated = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%MZ")
    write_readme(args.repo, all_rows, generated)

    if not args.keep_staging:
        shutil.rmtree(args.staging, ignore_errors=True)

    reasons = Counter(reason for _, reason, _ in excluded)
    summary = {
        "inventory_items": len(inventory),
        "raw_files_per_store": dict(raw_files),
        "on_disk_matches": len(on_disk),
        "already_in_index": reasons.get("already_in_index", 0),
        "already_in_repo": reasons.get("already_in_repo", 0),
        "truncated_excluded": reasons.get("truncated_capture", 0),
        "missing": len(missing),
        "exported_new": len(plan),
        "archives_new": len({r["archive"] for r in new_rows}),
        "index_rows_total": len(all_rows),
    }
    with open(os.path.join(args.evidence, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    json.dump(summary, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
