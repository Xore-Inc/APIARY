# Payload sample export to the public repository

`scripts/export-payload-samples.py` exports the deduplicated payload samples from the
payload inventory into the public research repository `Xore/Honeypot`. The export is
incremental and reproducible. It never executes a sample.

## Where it runs

On the store host, as root. The Dionaea store (`/var/lib/docker/volumes/dionaea-lib/_data/binaries`)
is root-only. The script needs python3 and `7za` (p7zip). Plaintext samples exist only in a
staging directory on that host, created 0700 and removed when the run finishes.

## Inputs

| flag | source |
|---|---|
| `--inventory` | `dashboard-payload-inventory-v1`, exported with `_search` (size 10000, `Preview` and `AnalysisPath` excluded) |
| `--store NAME=DIR` | one per store; NAME must match the inventory `Sources` value (`dionaea`, `cowrie`, `zeek-proxy-extract`) |
| `--yara` | optional `yara-analysis-v1` `_search` result, for the verdict column |
| `--exclude-sha` | optional file of sha256 values already in the repository |
| `--repo` | a checkout of the public repository; the script writes `payloads/` only |
| `--evidence` | a directory for the run summary and the excluded list |
| `--staging` | scratch directory for plaintext copies (0700, removed on success) |

Queries go to the search index through the Docker network alias of the cluster, not
through any published host port.

## Rules

1. Dedup is by content SHA-256. The inventory key is the SHA-256, and every on-disk file is hashed before it is matched.
2. Excluded, in order: already in the index (`payloads/INDEX.csv`), already in the repository (`--exclude-sha`), truncated captures (the store kept a partial file), missing from disk (the run stops unless `--allow-missing`).
3. Kind is taken from the inventory. PE files are split into `dll` and `exe` by the PE header characteristics.
4. Layout: `payloads/<platform>/<kind>/<family>/<YYYY-MM>/<sha256>.7z`, one archive per sample. Family is `unknown` until a family is attributed. The month is the UTC month of the file modification time in the store.
5. Each archive is 7z with LZMA2 (-mx9), AES-256 encryption and encrypted headers (`7za -mhe=on`). It holds one member, `<sha256><ext>`, at the same directory path. Password `infected`, the research convention documented in `payloads/README.md`.
6. Each archive must stay under `--archive-limit-mb` (default 90, GitHub's file limit is 100 MB). The script stops if one does not.
7. Incremental: samples already in the index are skipped and existing archives are never rewritten. Re-running with nothing new adds nothing.

## Outputs

- `payloads/<platform>/<kind>/<family>/<YYYY-MM>/<sha256>.7z`: one archive per sample.
- `payloads/INDEX.csv`: one row per sample, mapping sha256 to its archive path and member. Columns are sha256, md5, size_bytes, kind, platform, family, verdict, first_seen, source_sensor, archive, member.
- `payloads/README.md`: regenerated from the full index on every run (password, layout, totals, archive table).
- Evidence: `summary.json` (counts by reason) and `excluded.csv`.

`first_seen` is the file modification time in the store, not the first sensor event. The index
has no attacker addresses, internal hostnames or internal paths.

## Running it

```bash
# 1. Export the inventory and YARA verdicts from the search index (on the store host, read-only).
# 2. Hash-check and export as root, into a fresh work directory.
sudo -n python3 -I export-payload-samples.py \
  --inventory inventory.json --yara yara.json --exclude-sha exclude.txt \
  --store dionaea=/var/lib/docker/volumes/dionaea-lib/_data/binaries \
  --store cowrie=<cowrie downloads dir> \
  --store zeek-proxy-extract=<zeek proxy extract dir> \
  --repo <checkout of Xore/Honeypot> --evidence <evidence dir> --staging <staging dir>
```

Then copy `payloads/` into the public repository checkout, commit only the archives, the index
and the README, and push. The `payload-static-scan` workflow in that
repository scans each new archive, and every archive on manual dispatch.

## Tests

`scripts/tests/test_export_payload_samples.py` builds synthetic files only (no real samples).
It checks dedup, exclusions, layout, the round trip through `7za` with the documented
password, and that a second run adds nothing.

```bash
python3 -m unittest discover -s scripts/tests -p 'test_export_payload_samples.py'
```

## Primary store: encrypted copy on the store host's USB drive

`scripts/payload-samples-store.py` is the backup of every deduplicated sample. Each sample is one
GPG symmetric file (AES-256), named by its SHA-256 and kept in the same sorted layout:

```
/mnt/usb-recovery/apiary-payload-samples/<platform>/<kind>/<family>/<YYYY-MM>/<sha256><ext>.gpg
/mnt/usb-recovery/apiary-payload-samples/INDEX.csv
```

- The destination must be a mount point with free space, and the passphrase file must be root-only
  (mode 0600). The run refuses otherwise.
- Plaintext never touches disk: GPG reads the sample from the store and writes only the encrypted file.
- Every new file is decrypted again and its SHA-256 and size are compared with the name. A file that
  fails is removed and reported in `store-failures.json`; the run exits non-zero.
- `INDEX.csv` has one row per sample: sha256, md5, size, kind, platform, family, `verdict`,
  `truncated`, first_seen, source sensor, `store_path`, `enc_sha256` (the hash of the encrypted
  file) and `verified_utc`.
- `verdict` (#4461) is the same value the export writes: the YARA rule names from
  `yara-analysis-v1` joined with `;`, `none` when the sample was scanned and nothing matched, empty
  when the index has no result for it yet. Every run refreshes the verdict of rows already stored
  (a sample scanned after it was stored, or a changed rule set), so the first run after the column
  was added is also the backfill. A sample the YARA dump does not mention keeps its value. A run
  without `--yara` leaves the column alone. It holds no attacker addresses, hostnames or internal paths.
- Truncated captures are stored too, flagged `truncated=true`, because a backup should be complete.
- Incremental: a sample already in the index with its file present is skipped.
- A file that vanishes while the store runs (cowrie deletes its temp download after an aborted
  transfer) is logged on stderr and skipped; it never fails the run.
- An inventory sample that is no longer on disk is listed in `store-missing.json` and on stderr, and
  counted as `missing_truncated` (a cowrie partial) or `missing_complete`. Neither fails the run. Only
  a failed encrypt or verify does. The list is removed again after a run with nothing missing.
- Before a sample is reported missing, the store checks the ES bytes mirror
  (`dashboard-payload-bytes-v1`, read through the worker container). A mirror copy is decoded into the
  root-only work dir (tmpfs), must match the inventory size and the SHA-256 of its name, and is stored
  like a file from disk. Those hashes are listed as `recovered_from_es_bytes` in the run summary.
- The inventory and YARA dumps are single `_search` pages (size 10000, `track_total_hits`). A dump
  whose total is larger than the page is refused instead of silently storing a partial set.

The store has its own passphrase, separate from the backup set (`/etc/apiary-backup.pass`). It lives
in the password manager and in `/etc/apiary-payload-store-v2.pass` on the store host (root, 0600). The
value is never written to the repository, a log or a report. Until 2026-12-01 the store reused the
backup-set passphrase, copied to `/etc/apiary-payload-store.pass`; every stored file was re-encrypted
with the new passphrase and that old copy was then removed.

### Restore

```bash
gpg --batch --quiet --decrypt --passphrase-file <passphrase file> \
  /mnt/usb-recovery/apiary-payload-samples/<store_path> > /some/empty/dir/<sha256><ext>
sha256sum /some/empty/dir/<sha256><ext>   # must equal the name
```

Restore test, which decrypts one sample to a pipe and writes a proof record:

```bash
python3 -I scripts/payload-samples-store.py restore-test --dest <store root> \
  --sha256 <sha256> --passphrase-file <passphrase file> --evidence <evidence dir>
```

### Timer

`payload-samples-store.timer` runs the job every two hours (at :20 past the even hour, randomised by up
to 10 minutes), as root, with `nice` and `ionice -c3`. The schedule is a run-more-often choice, not a
path unit: every run re-hashes all stored and capture files (about 3 CPU-minutes), and the inventory
worker sees a new capture only on its own 5-minute scan, so a path trigger on the capture roots would
mostly fire before the inventory knows the file. `scripts/payload-samples-store-sync.sh` fetches the inventory and the
YARA verdicts through the payload-inventory worker (since #3592 the running task of the swarm service
`backend-workers_payload-inventory`, which reaches Elasticsearch on `apiary-es`), then runs the store. Install with
`sudo scripts/install-payload-samples-store.sh` on the store host. Install and enable only after the
first full run and the restore test have passed.

## On-demand GitHub analysis (#4141)

An operator asks for the GitHub analysis of one stored payload from the workbench. The
analysis is static only: nothing is executed and no unpacked file is uploaded.

Flow, all on the store host (homeserver) except the scan itself:

1. `process-github-requests.sh` takes the request through the dry-run gate, the denylist
   (on a decrypted copy in a 0700 tmpfs dir, removed at once) and the daily cap.
2. `publish-sample.sh` (a thin wrapper) runs `publish-archive.py`. It builds
   `<sha256>.7z` from the encrypted store with `build-sample-archive.py` (AES-256,
   encrypted headers, password `infected`, plaintext streamed into 7-Zip, never on disk),
   copies it to `payloads/<platform>/<kind>/<family>/<YYYY-MM>/` in `Xore/Honeypot`, sets
   the index status to `analysis requested`, and pushes. The push starts
   `payload-static-scan.yml`.
3. `collect-artifacts.py` (timer, `honeypot-github-collect.service`) waits for that run,
   downloads only the sample's `<sha256>.json` report from the `payload-scan-*` shard
   artifacts, and maps it into the dashboard result (`GITHUB_ANALYSIS_RESULTS_DIR`).
4. Rules, on a clean scan. `gh_rules.py` builds two rules: a strings rule (sample strings
   that no file in a benign reference set contains) and an exact-hash rule. Both must
   compile with yara-python, both must match the sample, and the strings rule must have
   zero hits in the benign set. The rule file is committed as
   `rules/yara/<family>/<sha256>.yar`. Sigma is not generated: a stored ELF, PE or text
   sample has no process or log telemetry. The result records that as not applicable.
   No LLM is used.
5. Removal, after the rules commit. The archive is deleted in a normal commit (no history
   rewrite, no force-push), and the index status becomes
   `analysed, rules generated, archive removed`.
6. Any failure keeps the archive, sets `failed: <step>` (for example `failed: scan`,
   `failed: rules: sample match`, `failed: archive removal`), and records the reason in the
   result so the dashboard shows it.

Identities and secrets:

- Pushes to `Xore/Honeypot` use the `xore-agent` GitHub identity, which has Write on the
  repo. Its token is `GH_PAT` in `/etc/honeypot-github.env` (root, mode 0600), written
  from `gh auth token` on the store host. It is passed to git and the API through an
  askpass helper and never appears in argv or logs.
- Commits use the project identity `Xore <Xore@users.noreply.github.com>` and carry no AI
  attribution.
- The store passphrase path comes from the store sync script's `PAYLOAD_STORE_PASSFILE`
  default, read at runtime.

Build box tooling: `/opt/apiary-rules-tools` (a venv with yara-python and sigma-cli). The
collect unit runs under it. `install-github-publisher.sh` refuses to install without it.

Tests: `Xore-Inc/apiary-analysis:github/tests/test_gh_analysis.py` (rules, report mapping, and a publish run
against a local bare repo) and `test_build_sample_archive.py`. Both run in the quality
workflow next to the bash gates.
