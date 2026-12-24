# Run targets, uploads, tools, share links, auto-delete, image inventory

Epic #4102. Issues #4221 (URL targets, Browser-only check, browser choice),
#4222 (upload a sample or email), #4228 (share links at queue time), #4226
(auto-delete across analyzers), #4223 (tools collection), #4225 (statictools
alone), #4224 (image inventory, software sets, locales).

The run dialog enables an option only when the backend honours it. The source of
truth is the per-route capability list in
`arcane/home/honeypot-dashboard/backend-service/src/run_options.rs`, made live by
the host readiness probe (`scripts/analyzer-readiness-probe.py`).

## URL targets and the Browser-only check (#4221)

- `POST /api/v1/workbench/runs` takes `target_url` and `url_mode` (`open` or
  `download`) instead of `payload_sha256`. `GET /api/v1/workbench/analyzers?url=`
  returns the catalog for a URL.
- The backend never fetches, resolves or connects to the URL. `run_target.rs`
  accepts only http and https, a public host name or public address (no
  loopback, private, link-local, CGNAT, documentation, multicast or reserved
  ranges, no single-label or `.local`/`.internal`/`.lan`/`.home.arpa` names), no
  user name or password, and ports 80, 443 or 1024 and up. The stored URL is
  ASCII from `A-Za-z0-9-._~:/?#[]@!$&()*+,;=%` only; everything else is
  percent-encoded. The run is keyed by the SHA-256 of that URL.
- The sandbox host checks the URL again (`winsbx.py check_url`) and checks that
  the marker's hash is the hash of its URL. `process-windows-web-requests.sh`
  then writes the guest launcher (`winsbx.py url-launcher`) in place of a sample.
- In the guest the launcher runs as the signed-in user (Medium IL) and starts the
  chosen browser with a network log (Chromium NetLog for Edge and Chrome,
  `MOZ_LOG=nsHttp:3` for Firefox). In `download` mode it starts the file the
  browser saved. It closes the browser before the run ends so the log is
  complete.
- After the guest stops, the host reads the log into the Browser data: the
  navigation chain with request and response headers per hop, and every request
  with its status and content type. It reads the files that appeared in the
  user's Downloads folder off the stopped guest's disk (never executed on the
  host). It stores them by SHA-256 in `/var/lib/apiary-uploads/run-downloads`,
  where the payload inventory lists them under the origin `sandbox-download`.
- Routes: the Windows sandbox takes URLs (`url_target`, `browser`). The Browser-only check
  (`browser-check`) is a light run on the same host: a disposable Windows guest,
  the guarded network by default, 60 s default and 180 s maximum
  (`RUN_DURATION_BROWSER_*`, hard maximum 300), no start location, elevation,
  command line or registry baseline diff. The Linux sandbox opens URLs too, in
  Firefox or Google Chrome on its Ubuntu desktop guest (#4182,
  [linux-desktop.md](linux-desktop.md)); CAPE refuses them with the reason: its
  URL tasks are not wired.
- The browser select lists only browsers the chosen image's inventory names
  (#4224). Today: win11 has Edge, Chrome and Firefox, server2025 has Edge and
  Firefox, and the Linux desktop has Firefox and Chrome.
- The Linux sandbox has three guest images (#4182): `default` (the Ubuntu desktop),
  `debian-arm64` (a Debian 13 arm64 server under QEMU's emulator,
  [linux-arm.md](linux-arm.md)) and `android14` (the AOSP emulator image,
  [android.md](android.md)). The readiness probe reports each under
  `guest_images["linux-sandbox"]`; `default` needs nothing from the probe. The
  Debian ARM guest refuses URL runs and live video, the Android guest takes APKs in
  the isolated mode only and refuses URL runs, live video, elevate and analyst
  control; the backend (`linux_guest_refusal`) and the runner give the same reasons.
- Every network mode, gate and the kill switch apply unchanged. A URL run is a
  Windows sandbox run.

## Uploading a sample or email (#4222)

- `POST /api/v1/payloads/upload?filename=` takes the file itself as the body. Only a
  verified administrator may upload: the actor assertion must have the admin role, and
  the header must match it. Each account may upload 30 files per 10 minutes.
- The body is streamed to a temporary file in `/var/lib/apiary-uploads/samples`
  and hashed on the way. It is refused past `UPLOAD_MAX_BYTES` (default 64 MiB,
  hard limit 256 MiB). The file is stored under its SHA-256, read-only. The client's
  file name is only shown, after sanitizing, and never used as a path. Its content
  type is ignored, and the file is classified by its content.
- The upload directory is one of the payload source directories. The inventory
  lists the file with `Sources: ["uploaded"]` and `Origin: "uploaded"`, so it never counts as a
  capture. The encrypted sample store picks it up like a capture
  (`scripts/payload-samples-store-sync.sh`, store `uploaded`). The sandbox, CAPE
  and Ghidra workers resolve it from the same directory.
- Emails: an upload that starts like RFC 5322 headers is parsed as `.eml`. A
  compound file with Outlook's property stream is parsed as `.msg`. Each
  attachment is stored as its own payload, and links in the body become URL
  targets. Archives are not expanded, compressed RTF is not decompressed, and an
  attached message stays one payload, so there is no decompression or nesting
  limit to enforce. The limits are 32 MiB per email, 50 attachments and 200
  links.
- Every upload is recorded in `dashboard-payload-uploads-v1`: who, when, the
  name, size, hash, the detected kind and the parent email.

## Share links at queue time (#4228)

Decision: privacy `link` means the run is only-me, and share links are created
when the run is queued. Each link has its own label, expiry (1 to 30 days) and
access code. The code is shown once and only its salted hash is kept. Codes are
rate-limited per address and a link locks after five wrong codes. Each link has
an access log and can be revoked. Up to 5 links can be added at queue time,
and more on the report (20 live per run). Queuing a run identical to one the same
user already has (same sample, analyzers and options) reuses that run, and the
links asked for are added to it, each with a new code. Anonymous visitors get the redacted
report through a link and its code, nothing else. `public` stays refused because
it would give unauthenticated access without a code.

## Auto-delete across analyzers (#4226)

When a run's `expires_at` passes, the retention sweep (backend worker) plans the
run's artifacts (`run_purge.rs`, version 2 marker `<run id>.purge`):

- Linux and Windows/Browser-only jobs: exports, PCAPs, TLS keys, screenshots,
  recordings, the diagnostics zip, the per-run working directory, browser
  downloads that no other kept result lists, and a URL run's launcher;
- CAPE results and the CAPE task (deleted through the CAPE API);
- Ghidra (with its report, call graph and transcript), Rev·Deck and statictools
  results of the run's sample, only when they were written after the run's
  child was queued and no other kept run shows them;
- the run's tools-collection files no other kept run uses.

`sandbox/honeypot-sandbox-purge.py` checks every entry's shape and removes only
the fixed paths for it. It never follows a link. It writes
`purge-<run id>.receipt` beside the Linux exports. The sweep deletes the run's
index documents and the run only after the receipt verifies that nothing
remains. Those documents are `sandbox-analysis-v1`, `cape-analysis-v1`,
`ghidra-analysis-v1`, `ghidra-report-artifacts-v1`, `revdeck-analysis-v1`, the
download payloads' inventory and bytes documents, and the share access records.
It then records the purge in `dashboard-run-purge-log-v1`.

Dry run: `RUN_PURGE_DRY_RUN=1` on the backend worker plans each expired run and asks
the host for a listing. Nothing is removed and the run is kept with its
`purge.would_remove`. On the host, `honeypot-sandbox-purge.py --dry-run [--marker FILE]`
prints the same listing.

## Tools collection (#4223)

- `POST /api/v1/workbench/tools?filename=` (administrators only) streams one
  file, at most 32 MiB, into `/var/lib/apiary-uploads/tools` under its SHA-256.
  That directory is not a payload directory. The answer carries the file's
  detected kind.
- A run takes `tools: [{sha256, name}]`: at most 10 files and 64 MiB in total,
  with sanitized and unique names, each checked against the stored file.
- Before the guest boots, the host checks each file's hash again and copies it
  into the guest offline: `C:\Analysis\Tools\<name>` on the Windows sandbox and
  `/opt/honeypot/tools/<name>` (owned by the sandbox user) on the Linux sandbox.
  CAPE and the Browser-only check refuse a tools collection.

## statictools on its own (#4225)

The `statictools` analyzer writes `<sha>.statictools` into the Ghidra spool.
`honeypot-statictools-worker.path` and `.service` run
`ghidra-worker.py --statictools-only`, which uses its own lock so a long Ghidra
analysis never holds it back. It runs capa, FLOSS, LIEF and the fuzzy hashes on
the statictools sidecar, without Ghidra or the GPU, and writes
`<sha>_statictools.json`. The readiness probe reports the route `statictools`:
the path unit is active and the sidecar answers `/v1/health`. The local-LLM
report per run stays disabled until the model choice from the LLM benchmark
(#4245, #4146).

## Image inventory, software sets, locales (#4224)

`sandbox/image-inventory.py` reads each golden image read-only with libguestfs
and writes `/var/lib/apiary-image-inventory/<route>/<image>.json`:

- applications with version and publisher;
- hot fixes (the KB and cumulative-update packages in `servicing\Packages`);
- display languages;
- browsers;
- the software set (`office` when Office is installed, else `base`);
- the image's SHA-256, taken from the build's sidecar.

It runs after `prepare-linux-base.sh`. On the Windows host
`golden-image-status.sh` runs it with `--refresh` for any golden image whose
inventory is missing or was read from another build. The readiness probe serves
an inventory only while it matches the image on disk. The run dialog's
Applications and Hot fixes tabs show it.

Software set and locale choices are offered only where an image has more than one.
Today every image has one display language (en-US) and one software set, so both
stay disabled, and the reason names what each image has installed.

## Host install

`sandbox/install-run-targets.sh` (`--check` compares) installs the upload and
inventory directories and the Linux and Windows runner files. It also installs
the purge script and unit, the inventory tool, the golden-status unit, the
Windows domain renderer (`windows/setup/render-domain.py`, #4859) and the
CAPE worker, keeping a `.bak-runtargets-<stamp>` backup of every file it
replaces. The statictools units come with
`Xore-Inc/apiary-analysis:ghidra/install-analysis-host.sh --host-files-only`, and the probe with
`scripts/install-analyzer-readiness.sh`.
