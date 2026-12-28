# Payload analysis workbench

The dashboard's `/payload-workbench/results` route is the owner-isolated review surface, and its `workbench-builder` section is the unified orchestration surface for issue #155. It is a separate page rather than an extension of `/ghidra`: recipes and parent runs span deterministic analysis, Ghidra, and two sandbox backends, while `/ghidra/{sha256}`, `/payloads/{sha256}/sandbox` and `/payload-analysis/{sha256}` remain the canonical native result renderers. (#4041: sandbox links use the payload path because the dashboard's `/sandbox/{x}` route takes a payload hash; `GET /api/v1/sandbox/{key}` accepts a job id or a SHA-256, newest run first.)

## Trust boundary

The browser supplies a captured SHA-256, analyzer IDs from a fixed registry, and three bounded orchestration values: timeout, maximum queue age, and retry allowance. It cannot supply a filesystem path, URL, command, container, VM, network policy, prompt, model tag, credential, environment variable, or free-form JSON. The server resolves the capture from its existing read-only payload mounts and writes only the same empty `{sha256}.request` markers used by the legacy Ghidra and sandbox submit routes.

The dashboard has no Docker, libvirt, systemd, Ghidra, statictools, Ollama, or host-worker socket. Dynamic children retain the existing KVM isolation and fixed network policy. Cancellation removes one exact, still-pending marker; after the host handoff claims it, cancellation is refused and never becomes a process, container, VM, or GPU kill.

GitHub publication is deliberately absent from `Run all`. The workbench links to the existing administrator-only publisher, which retains its confirmation, dry-run, audit, and external-egress gates.

Run ownership is likewise never taken from client input. The Rust tier derives it from the caller's verified identity, forwarded by the BFF as an internal-only `x-actor-username` header the browser cannot set, and rejects any request missing it. A request's `owner` field is accepted on the wire for compatibility and is not deserialized at all, so no handler can make an access decision out of it, and there is no "act as another operator" override for any role — an admin sees and acts on their own runs like everyone else (#3110).

## Analyzer registry

Seven analyzer IDs, one server-computed `workbenchAnalyzer` registry
(`backend-service/src/workbench_domain.rs`). A run selects 1-5 of them; the server
rejects zero selections, more than 5, an unknown ID, or a duplicate.

| ID | Applicability | Adapter | Result link | Concurrency class |
|---|---|---|---|---|
| `deterministic` | every captured payload | immediate bounded local analysis | `/payload-analysis/{sha256}` | CPU |
| `ghidra` | executable, library, or unknown binary | existing Ghidra request spool | `/ghidra/{sha256}` | shared GPU |
| `linux-sandbox` | dynamically supported non-Windows payload | existing Linux web-request spool | `/payloads/{sha256}/sandbox` | Linux KVM |
| `windows-sandbox` | dynamically supported Windows payload | existing **isolated** Windows web-request spool | `/payloads/{sha256}/sandbox` | Windows KVM |
| `windows-ghosts` | dynamically supported Windows payload | separate, **WAN-permitted** GHOSTS-driven Windows spool | `/payloads/{sha256}/sandbox` | Windows/GHOSTS KVM |
| `revdeck` | code artifacts | independent spool (`REVDECK_REQUEST_DIR`/`REVDECK_RESULTS_DIR`), drained by `drain_revdeck()` -- no dependency on the Ghidra REST job (#78/#276) | `/revdeck/{sha256}` | shared GPU |
| `cape` | dynamically supported Windows payload | independent CAPE-managed spool, its own guest/bridge/API worker and golden image | `/cape/{sha256}` | CAPE KVM |

Applicability follows the payload's classification, which is made from its
content. The first 1 MiB decides where it names something; where it does not
(text, unknown binary, ZIP), a longer file is read in full, up to 32 MiB, past
any filler at its start. A longer one is `unclear`: it gets the static analyzers
and no detonation route.

**`windows-ghosts` is loud on purpose, not just another sandbox row.**
Every other dynamic route (`linux-sandbox`, `windows-sandbox`, `cape`) is
air-gapped — FakeNet/INetSim or an equivalent answers everything, so C2
checkins and second-stage downloads go nowhere real. `windows-ghosts`
inverts that deliberately: its guest reaches the real internet (only
LAN/RFC1918 is firewalled off), for the cases where GHOSTS' persona
realism against real infrastructure is the actual point of the run. The
registry's own `DisplayName`/`Description` for this one carry an explicit
⚠ warning rather than reading like an interchangeable sandbox option, and
it's the one route this document calls out by name rather than folding
into "the sandbox routes" — see ["Sandbox submission, detonation, and
result return"](ARCHITECTURE.md#sandbox-submission-detonation-and-result-return)
in the architecture doc for how every dynamic route's network posture
compares side by side.

`cape` is a second, independent Windows detonation route alongside
`windows-sandbox` and `windows-ghosts` — its own guest, network, and golden
image, purpose-built for debugger-class time evasion (long sleeps, `rdtsc`
checks) that persona realism alone cannot defeat. The backend queues a
`{sha256}.request` marker in `CAPE_REQUEST_DIR` (#4049), the host's
`honeypot-cape-worker.path` runs the analysis, and the run reconciles from
`{sha256}_cape.json` in `CAPE_RESULTS_DIR` (summary: malscore, signature
count, category; result link `/cape/{sha256}`). A route whose spool is not
configured, or whose host probe is not ready, is listed as unavailable with
the reason and cannot be queued.

The registry's declared `Concurrency` class is per-run metadata attached to
each child record, not (today) a semaphore this Go process itself enforces
— actual mutual exclusion for the KVM-backed routes lives at the host
worker/libvirt level. Every current analyzer is local-only (`LocalOnly:
true` on all seven) — nothing in this registry calls out to a third-party
service.

Availability and applicability are computed on the server. An unavailable or incompatible child is retained as `skipped` with a reason, so a parent run explains what did not execute. Model drift is advisory and never changes this decision: deterministic analysis and ingestion continue when the model-status adapter is unavailable or reports drift.

## Host readiness probe and SHA-256 re-key (#4031, #4030)

A route that has a spool is not necessarily a route that runs: nothing may
consume the spool, the guest VM may be shut off, or Rev·Deck may have no API
base. The backend container cannot see systemd or libvirt, so the host writes
the answer for it.

**Readiness probe.** `scripts/analyzer-readiness-probe.py`, run every 60 s by
`analyzer-readiness.timer`, writes
`/var/lib/docker/volumes/dashboard-state/_data/analyzer-readiness.json`
(owned by uid 65534, the backend's user). The backend reads it as
`/state/analyzer-readiness.json` (`ANALYZER_READINESS_FILE`) and calls a route
ready only when its spool is usable **and** a report younger than five minutes
says so. A missing or stale report means not ready. The probe is read-only:
`systemctl show`, `virsh domstate`, a presence check of a few files, the
detonation bridges' isolation gates and drop counters (#4047), and a read of
the Ghidra defaults file. It never starts anything.

| Route | Ready when |
|---|---|
| `linux-sandbox` | `honeypot-sandbox-isolation.service`, `honeypot-sandbox-worker.path` and `honeypot-sandbox-web-requests.path` active; base image, `vmlinuz` and `initrd.img` present under `/var/lib/honeypot-sandbox/base` (#4041) and sealed read-only; `linux-isolation.sh verify` passes and no isolation alert (#4047) |
| `windows-sandbox` | a Windows runner unit is installed (none yet), `win11-sandbox` is running, `bridge-isolation.sh verify windows` passes and no isolation alert (#4048) |
| `windows-ghosts` | a GHOSTS runner unit is installed (none yet) and `win11-ghosts` is running |
| `cape` | `cape`, `cape-processor`, `cape-rooter`, `cape-web`, `honeypot-cape-inetsim` and `honeypot-cape-worker.path` active; golden image and `/etc/default/honeypot-cape` present; `win11-cape` defined (CAPE boots it per analysis); `bridge-isolation.sh verify cape` passes and no isolation alert (#4049) |
| `revdeck` | `REVDECK_API_BASE` set in `/etc/default/honeypot-ghidra` |

**Isolation alert (#4047).** The report also carries `isolation`: per
detonation bridge, whether its gate passed and the packets its host table has
dropped since it was loaded. A drop on an alerting chain is an alert: on
`virbr-hpsbx` any `inet` input or forward drop (strict `rp_filter` drops
everything from that bridge first, so a table drop means a guest got past
it); on `virbr-cape` and `virbr-sandbox` a forward drop (a guest tried to
leave its segment through the host). The route is then not ready, and
`GET /api/v1/source-health` `sandbox_isolation` carries it, so the source
health page shows an error banner and the dashboard raises a danger toast.
Source health was chosen over the alert webhook because the probe already
hands its report to the backend through the state volume (no new write path
from the host into Elasticsearch, and no synthetic alerts mixed in with
attacker-derived ones), because it is the page an operator opens when
something is wrong, and because the webhook is optional per deployment.
After investigating, reset with `linux-isolation.sh reset-counters` or
`bridge-isolation.sh reset-counters <cape|windows>`.

The run dialog shows the probe's reason for every route that is not ready,
and `create_run` refuses a route that is not ready.

Install, and re-run after every change to the probe (systemd cannot execute a
script under `/home` on this host, so the installer copies it to
`/usr/local/libexec`):

```bash
bash scripts/install-analyzer-readiness.sh
sudo /usr/local/libexec/apiary-analyzer-readiness-probe.py --print   # what the backend will see
```

**SHA-256 re-key of Dionaea captures.** Dionaea names Windows captures by MD5;
Ghidra, Rev·Deck and the sandboxes address samples by SHA-256.
`payload-sha256-rekey.path` watches
`/var/lib/docker/volumes/dionaea-lib/_data/binaries` and runs
`payload-sha256-rekey.service`, which gives each new MD5-named capture a
hardlink under its SHA-256. It never copies, moves, deletes or executes a
capture; the MD5 name stays as an alias on the same inode.

```bash
bash scripts/install-payload-sha256-rekey.sh
# one-off backfill, dry run first, then --apply
sudo python3 -I /usr/local/libexec/apiary-payload-sha256-rekey.py --dir /var/lib/docker/volumes/dionaea-lib/_data/binaries
```

`install-homeserver.sh` runs both installers (`analyzer-readiness`,
`payload-sha256-rekey` steps).

## Recipes and runs

Recipes are stored in Elasticsearch (`dashboard-workbench-recipes-v1`, one immutable document per `id:revision`). Each edit appends a new revision written with `op_type=create`, so a genuine race on the same revision number conflicts instead of silently overwriting; an optimistic `base_revision` check rejects lost updates at the API layer too. A recipe is either private to its authenticated subject or shared. Submitted runs copy the selected revision into `recipe_snapshot`, so a later recipe edit cannot change the meaning of an existing result.

Parent runs live as documents in `dashboard-workbench-runs-v1`. The idempotency digest covers owner, captured hash, recipe ID/revision, and the normalized typed selection, and, together with the 30-second submit window it falls in, makes the run's own document ID (`run_` + SHA-256) -- a duplicate submission is detected by an atomic ES create conflict rather than a directory scan, which holds correctly across multiple dashboard instances. An identical request within that window (the current or the previous one) while the first run is still in flight returns that run instead of queueing duplicate children (a double click, a retried request). Any later identical submit, or one after the first run finished, is a new run with its own ID that is queued and executed (#4582: before, every identical submit was answered with the first run, even a finished one, so deliberate reruns never ran). There is no local-disk fallback: every dashboard instance reads and writes the same ES indices (#405 follow-up).

Child lifecycle states are `queued`, `claimed`, `running`, `completed`, `skipped`, `failed`, `timed_out`, and `cancelled`. Polling reconciles request markers, existing worker status files, and native result timestamps. One failed child produces a `partial` parent when another child completed, and every completed child links to its native escaped result.

Every attempt of a child keeps its own record in the run's `attempt_log` (#4697): when it was asked for, admitted, started and finished, how it ended and why, and the outcome of the clean-up after it. A retry adds a record and never overwrites the one before. The runner writes a receipt after its reset ([run targets](https://github.com/Xore-Inc/apiary-sandbox/blob/main/docs/sandbox/run-targets.md)); the reconcile reads it and files the clean-up as passed, failed or, without a receipt after an hour, not measured. `cleanup_pending` marks runs that still wait for one. Nothing waits for the receipt: a result is shown as soon as it is there. Clean-up outcomes aren't part of a shared report. `GET /api/v1/analysis/performance` reads waiting, running and total times from these records.

The sandbox routes (`linux-sandbox`, `windows-sandbox`, `windows-ghosts`, `browser-check`) detonate one request at a time on their host (#4621). While the host is running another run of the same route, a child still waiting for it keeps both deadlines ahead of the present: its maximum queue age and its analysis timeout only count while the host is free for it, and its reason says what it waits behind ("it is running another run of this route, N more waiting"). The first time the host is seen working on the child itself, `started_at` is set and the analysis timeout counts from there. A waiting child stops being held this way six hours after it was created, so a marker a crashed worker left behind cannot keep it open. When a child does exceed its queue age, the reconcile also removes its `{sha256}.request` marker, as a cancel does, so the host does not detonate a sample the run has already given up on. Where the reconcile may not write, in the worker, the `workbench-withdraw` loop of the mounted service removes the marker within about a minute (apiary-backend#166).

The real-network modes (`tor`, `guarded`, `proxy`) share one egress gateway across the Linux and Windows routes, so only one such run goes out at a time (#4641). The host holds back a real-network request while the other route has the gateway: the Linux worker keeps it in `inbox/queued`, and the Windows drain leaves the `.request` unclaimed. The reconcile paces such a child the same way, with the reason "waiting for the egress gateway: the other sandbox route is running a run", and the same six-hour cap. `netgw.py up` makes the busy check and the gateway start a single step under `/run/lock/honeypot-netgw-egress.lock`. `--wait-busy` covers two routes that start at the same moment.

Runs nobody is viewing are reconciled by the `workbench-reconcile` worker loop (#1801), which runs in `backend-worker` on the homeserver (moved out of `backend-service-mounted` in #3685, so the mounted HTTP API can later move off the spool host). It mounts the analyzer spools read-only, never writes or moves markers, and writes only `dashboard-workbench-runs-v1`. Marker removal stays in the mounted service: on cancel by the API, and for runs that ended while waiting by its `workbench-withdraw` loop.

### Following finished runs

An account can save a filter and gets every run that finishes from then on and fits it in an inbox of its own (#4705). A filter names a sample, a file type, an analyzer, an outcome and a tag; an empty field asks for any. It covers the account's own runs, or every account's runs for an administrator. An account follows at most 20 filters.

- **When.** The write that finishes a run also marks it (`updates_due`), and the backend hands it over at once. Nothing asks for new runs at intervals. If a process ends between the two, the `workbench-reconcile` loop finds the mark after a minute, delivers it and logs a warning. A mark older than five minutes is shown as "Delayed".
- **What counts as news.** A run that finishes, one that ends in another way or after a retry, and a finished run that is given the tag a filter asks for. The same news is never delivered twice.
- **From when.** From the moment of saving. A new filter and the end of a pause start anew; what finished in between isn't delivered.
- **Rights.** An update only names its run. Each time the inbox is read, the runs are looked up with the caller's rights of that moment, so a run the caller may no longer open is missing from the list and from the numbers.

The filters are in `dashboard-run-subscriptions-v1` and are part of the essentials backup. The updates are in `dashboard-run-updates-v1`, are removed after 90 days and aren't backed up. The backend routes are `/api/v1/workbench/subscriptions` and below. Saving, changing and removing a filter and marking updates as read are in the audit log.

`/payload-workbench/results` is the owner-isolated cross-payload review surface. It reconciles retained runs before rendering, summarizes active/completed/partial/failed states, supports bounded server-side search by hash, recipe, analyzer, or state, and links every child to its canonical native report when one exists. Retry and cancellation remain on the selected payload's workbench page so operational mutations stay contextual.

```mermaid
sequenceDiagram
  autonumber
  participant Op as authenticated operator
  participant DB as dashboard
  participant ES as Elasticsearch<br/>dashboard-workbench-runs-v1
  participant Spool as existing analyzer spools<br/>(Ghidra / Linux+Windows+GHOSTS sandbox /<br/>Rev·Deck / CAPE) -- each its own,<br/>separate spool and trust class

  Op->>DB: submit recipe or typed selection for {sha256}
  DB->>DB: compute idempotency digest<br/>(owner + hash + recipe rev + selection)
  DB->>ES: PUT run_{digest} with op_type=create
  alt digest already exists
    ES-->>DB: 409 conflict
    DB-->>Op: return the existing run, no new children queued
  else first submission
    ES-->>DB: created
    loop each applicable, available analyzer
      DB->>Spool: write {sha256}.request marker (same spool the legacy submit routes use)
    end
    DB-->>Op: new run, children in queued/skipped state
  end

  Note over Op,DB: later, on any page view of this run
  Op->>DB: GET run
  DB->>Spool: reconcile request markers,<br/>worker status files, native result timestamps
  DB->>ES: CAS update (seq_no/primary_term) if any child state changed
  DB-->>Op: current run + child states
```

An unavailable or incompatible analyzer never reaches the spool step — it's
recorded `skipped` with a reason at submission time, so the run always
explains what did not execute rather than silently omitting it. There is no
local-disk fallback for the run/recipe documents themselves: Elasticsearch
unreachable means workbench submission/reconciliation is unavailable, not
degraded to a stale local copy (#405 follow-up).

### Windows sandbox run options (#4227)

`windows-sandbox` takes run options like `linux-sandbox` and `cape`
(`backend-service/src/run_options.rs` is the source of truth; the registry
serves the spec to the run dialog, and `create_run` refuses anything the route
cannot honour, with the reason). The marker it writes to the Windows request
spool carries the normalized options (`{"version":1,"route":"windows-sandbox",
"sha256":...,"options":{...}}`); an empty marker means all defaults.

- **Duration:** default 120 s, maximum 600 s, set with
  `RUN_DURATION_WINDOWS_DEFAULT_SECONDS` / `RUN_DURATION_WINDOWS_MAX_SECONDS`
  on the backend (hard maximum 900 s, minimum 30 s).
- **Start location:** Downloads (default), Desktop, User home, AppData,
  Temp, Windows dir and Root drive; the last two need elevate.
- **Supported:** change extension, hide source, command line (PE
  executables only), auto-confirm UAC, elevate, interactivity (automated or
  off). **Refused:** browser (URL mode), software set (one per guest image)
  and locale (the images are en-US).
- **Guest image** (`guest_image`): `win11` (default), `win10`, `server2025`.
  Every other route has one image and accepts only a blank or `default`
  value. An image is offered, and accepted by `create_run`, only while a
  fresh readiness report says `guest_images["windows-sandbox"][<id>].ready`;
  a missing or stale report refuses it with the reason, as for network modes
  (`network_modes["windows-sandbox"]`, gated the same way as Linux and CAPE).
- **Subfolder and working directory** (APIARY#4673, Windows and Linux
  sandbox): `start_subfolder`, a folder below a start location in the guest
  user's own folders, and `working_directory`, one of those folders (blank:
  where the sample lies). Offered and accepted only while the readiness report
  says `run_layout[<route>].ready`, that is when every installed sandbox script
  takes them. `GET /api/v1/workbench/placement` previews both paths.
- **Screenshots:** the runner writes `<job>.screenshots.png` (a contact
  sheet) and `<job>.screenshots.zip` (the frames) next to its result JSON.
  The importer stores them in `sandbox-export-artifacts-v1` as kinds
  `screenshots` (`image/png`) and `screenshots_zip` (`application/zip`),
  served by `GET /api/v1/artifacts/sandbox/{job}/{filename}`.

## Comparing two settings of one sample

A comparison (#4674) runs one sample twice with two different sets of settings, for example two guest images or two durations, and keeps the two runs together. It only organises runs: each goes through the same checks and the same start as a run submitted on its own, and has its own state, result and page.

- **Limits.** A comparison counts as two runs from the moment it is submitted. Without room for both, neither starts.
- **Order.** The first run starts at once, the second when the first has ended, whatever its result. Its settings are checked again at that moment; if they are no longer allowed, or the sample is gone, it fails with the reason and nothing is sent to the host.
- **What starts the second run.** The host's result file, a cancel, or somebody opening the first run after it ended. The `workbench-comparisons` loop of the mounted service watches the result folders for that. Every five minutes it also looks by itself, which covers a restart and a first run that timed out. A second run that could not start within 24 hours times out.
- **Cancel.** A run that has not been taken up by its host is cancelled; one that has goes on to its end.
- **Left out.** CAPE and the GHOSTS route: their results do not name the run they belong to, so two runs of one sample cannot be told apart. Share links are added on each run afterwards.
- **Guest image.** The group records which image each run was planned with and started with, and says so when the image changed in between.

Submitting is safe to repeat: the client makes an `operation_id` once, and sending it again answers the same comparison. A submit that was interrupted is finished by the loop. Groups are stored in `dashboard-workbench-comparisons-v1` and removed once neither run is stored any more. `workbench_comparison.create`, `.start_run` and `.cancel` are audited with the account that submitted or cancelled it.

## Archived runs

An owner holds at most 100 runs that count (`MAX_RUNS_PER_OWNER`, apiary-dashboard#607). Archiving a run sets `archived`, `archived_at` and `archived_by` on its document. An archived run no longer counts toward the limit, and the run list leaves it out unless it is asked for (`archived=include|only`). Nothing of it is deleted: its document, children, results, artifacts and share links stay. It still opens by id and in the payload's run view, and restoring it makes it count again. The whole-store cap (`MAX_RUNS`) still counts every run, archived or not. So that one account cannot take the whole store, it may hold at most `MAX_RETAINED_PER_OWNER` (400) stored runs, archived ones included; a run leaves the store when its auto-delete date passes.

## Limits per account

The backend counts these in memory, per account, over a sliding window of 10 minutes (`caller_limits.rs`). A restart starts counting afresh; the queues' global caps stay in force.

| What | Limit |
|---|---|
| Runs started (`POST /api/v1/workbench/runs` and `.../again`; `POST /api/v1/workbench/comparisons` counts as two) | 30 in 10 minutes |
| `POST /api/v1/sandbox/submit`, `/ghidra/submit`, `/github-analysis/submit` | 30 in 10 minutes each |
| Ghidra analyses waiting in the queue (direct submits and runs) | 20 at once |

A request that is refused for another reason, or that answers with a run already going, is not counted. An answer at a window limit is `429` with `Retry-After` and `retry_after_seconds`. At the Ghidra share a direct submit answers `429`, and a run shows the reason on its Ghidra child.

A GHOSTS request marker names its run, as the other sandbox routes' markers do: a second run of the same target on that route is refused while the first still waits.

## Share links

For existing Elasticsearch indices, follow the [share date migration and recovery guide](workbench-share-dates.md) before switching mappings.

A run's owner can share its report as a read-only link (#4102): each link has its own expiry (1 to 30 days), an optional label ("for vendor X") and its own access code, and a run carries up to 20 live links. The link opens for any signed-in user, or for a visitor who enters the link's access code. The code is generated with the link and shown once to its creator; `dashboard-run-share-access-v1` keeps only its salted SHA-256, together with the link's counts, lock state and access log (time, signed-in user or code holder, the client's network as the BFF truncates it, user agent; newest 500 entries). Five wrong codes lock the link for code holders (signed-in users still open it); the BFF also limits code attempts per client address. The view is the redacted report only: run state and analyzer summaries, no owner, no samples, no links. Endpoints: `POST .../runs/{id}/shares` (answers the code and the link's token once), `DELETE .../shares/{share_id}`, `POST .../shares/{share_id}/open` (BFF only), `POST /api/v1/workbench/shares/open` (the same open by the link's token, BFF only), `GET .../shares/{share_id}/access` (owner or administrator).

The link's token is signed and checked by the backend (apiary-dashboard#578): `<base64url payload>.<base64url HMAC-SHA256>`, the payload `{"v":1,"run","share","exp"}` with `exp` the record's expiry, keyed with `SHARE_LINK_SECRET` (`run_share_token.rs`; both backend instances read it from their stack's `share-link.env`, see `honeypot-dashboard/.env.example`). It is the format and the key the dashboard's BFF signed with before, so the links it issued still open. The token grants nothing by itself: the share record is checked on every open. `POST /api/v1/workbench/shares/open` checks the signature and then the expiry, refuses a code-less open by someone who is not signed in without counting it, and answers every refusal as `{opened: false, refused, message}` (malformed, signature, expired, unavailable, code with `attempts_left`, locked) in the words the shared page shows.

A verified administrator may create and revoke links on any account's run (dash#557, Xore 2026-12-06), whatever the run's visibility. "Verified" means the signed user assertion carries the admin role (`trust::VerifiedActor`, attached under `ACTOR_ASSERTION_MODE=enforce`, which the live backends run); a role header or body field never counts, and the dev credential pair's admin (`dev:` actor, #3866) stays on its own runs. Each link records its creator in `created_by`, which for an administrator differs from the run's `owner`, and an administrator's revoke on someone else's run is recorded in `revoked_by`; both are also logged. The owner's Shared links panel lists every link on the run, including the administrator's, with "Created by <admin>", and the link's access log is readable by the owner and by administrators. The 20-live-link cap is per run, counting the owner's and administrators' links together. Everyone else stays on their own runs: a create or revoke on another account's run answers 404 ("run not found, or not yours to share"), the same as a run that does not exist, and the dashboard shows that as a refusal, not a script error. Under `off`/`log` (no verified actor) the owner check rests on the BFF's `x-actor-username`, as every other workbench write does.

## HTTP contracts

All APIs require a live administrator identity. Every mutation additionally requires a same-origin request, `application/json`, and the closed request schema. (A 64 KiB body cap and unknown-field rejection were part of the original Go contract; neither is present in the Rust tier, so do not rely on them.) Create, read/list, reconcile, cancel, and retry are further scoped server-side to the caller's verified owner identity (see Trust boundary) — a request's `owner` field is ignored entirely, never an access decision (#3110).

Routes are registered in `backend-service/src/main.rs:456-468`. The hash is a **query** parameter on the registry and list routes, not a path parameter, and `cancel`/`retry` share one route via an `{action}` segment rather than being separate paths.

| Method and route | Purpose |
|---|---|
| `GET /api/v1/workbench/analyzers?hash=…` | server-derived registry, applicability, external-publication notice, and advisory model health |
| `GET /api/v1/workbench/recipes` | visible private/shared recipe revisions |
| `POST /api/v1/workbench/recipes` | append an immutable recipe revision |
| `GET /api/v1/workbench/targets?q=…&selected=…&size=…` | the new-run dialog's sample picker (apiary-dashboard#578): the newest matches of the operator's text (the payload list's free-text match) as picker options with their labels written out (`<hash16>… · kind · platform`), the `selected` SHA-256 listed first when the search misses it, the match total and the note under the list. Reads three inventory fields; `size` 20 by default, at most 50. |
| `GET /api/v1/workbench/runs?hash=…&limit=…` | recent parent runs for the caller and payload (every account's for a verified administrator). With `paging=cursor&after=…` (apiary-dashboard#554) it walks them newest first on one point-in-time snapshot, `limit` being the page size (at most 100), and answers `total` and `next` (a full page always carries a cursor; `total` says whether anything is left). An expired cursor is 410, a cursor from another list 400. `archived=exclude` (default) \| `include` \| `only`, `order=oldest` and `mine=true` (only the caller's own runs, also for an administrator) narrow it (apiary-dashboard#607). Every answer carries `quota: {active, max}`: the caller's own runs that count toward the per-owner limit. |
| `POST /api/v1/workbench/runs` | submit a saved revision or typed one-off selection |
| `POST /api/v1/workbench/runs/archive` | `{ids, archived}`: archive (`true`) or restore (`false`) one run or up to 100 (apiary-dashboard#607). The owner, or a verified production administrator for any account's run. Answers `{changed, unchanged, missing, quota}`; each id is audited (`workbench_run.archive` / `workbench_run.unarchive`). |
| `POST /api/v1/workbench/comparisons/preview` | what a comparison of two variants would run: their differences, the longest guest time, the limits, what is left out and why, and why it cannot be submitted. Stores and starts nothing (#4674) |
| `POST /api/v1/workbench/comparisons` | submit a comparison: exactly two variants of one sample, with an `operation_id` made once by the client |
| `GET /api/v1/workbench/comparisons/{id}` | a comparison with each run's own state and reason, and the parameters for comparing the results. The owner, or a verified administrator |
| `POST /api/v1/workbench/comparisons/{id}/cancel` | cancel what its hosts have not taken up; `outcome` says what happened to each run |
| `GET /api/v1/workbench/runs/{id}` | reconcile and return one parent run |
| `POST /api/v1/workbench/runs/{id}/children/{analyzer_id}/{action}` | bounded deliberate retry, or cancel an exact pending marker when supported (`action` ∈ `retry`\|`cancel`) |
| `GET /api/v1/analysis/runs?since=…&tab=…&path=…&status=…&hash=…&page=…&size=…&tz=…` | every analysis path's runs as one merged list (apiary-dashboard#578): the caller's workbench children (every account's for a verified administrator), the GPU queue's triage and Rev·Deck jobs, and the sandbox, CAPE, Ghidra (plus its static tools), Rev·Deck, YARA and GitHub result documents, deduplicated (a workbench child wins over the index document for the same result), newest first, filtered by tab/path/status/hash and paged (50 rows by default, at most 200). The answer carries the formatted display fields (times in the caller's time zone, clock and relative/absolute preference; `tz` is the browser's zone for the `browser` preference), the filter options with their counts, the tab counts, and the sources that failed (`missing`) or hold more than Elasticsearch's 10,000-document window (`capped`). The merged list is reused for 10 s per caller scope and window. |
| `GET /api/v1/analysis/runs/counts?since=…` | the results page's tab counts from the same merge: each analyzer tab's runs and the caller's workbench runs in the window |
| `GET /api/v1/payloads/{hash}/runs?run=…&kind=sandbox&tz=…` | one payload's workbench runs for the payload page's run view (apiary-dashboard#596, #580): the drop-down's runs newest first (time, analyzers with their guest image, state; a run still going reads `in progress`), and the selected run written out (facts, and each analyzer's state, summary, options line, result link and, for the Windows, Linux and CAPE sandboxes, its workspace). Without `run`, or with one the caller cannot see, the newest completed run is selected. `kind=sandbox` keeps the runs with a sandbox analyzer. Scoped like the run list; read only. |
| `GET /api/v1/workbench/runs/{id}/records/{analyzer_id}?tz=…` | what one sandbox analyzer of a run recorded, for the run view (#4182). `output` is the guest's standard output cut at its `## ` headings (the Android runner's install, launch, written files and logcat sections; the Linux runner's "files written by the run"), then standard error and the runner's log, each its first 80 lines of at most 400 characters, with a note when cut and `open` for the sections the view shows unfolded (the first, the logcat lines and the files written with their content). `files` lists the files created or changed (`changed_files`: the runner's `files-created-or-changed.tsv`, or the Windows guest's `op path` lines), joined with `files_written` for the operation, writing process and time, plus the content preview the Android and Linux (ELF) runners print for a small text file; at most 200 rows, each with an `id`. `artifacts` lists the job's exported files with their size and their dashboard download link (`/api/artifact/sandbox/{job}/{filename}`). The record is `sandbox-analysis-v1/_doc/sandbox:{job}`. Scoped like the run view, and an administrator's read only (`ADMIN_READ_ROUTES`). |
| `POST /api/v1/workbench/runs/{id}/again` | runs a run again with exactly its settings (apiary-dashboard#683): target, analyzers, limits, options, the automation profile's actions as they were then, tools, visibility and retention. The new run is the caller's, whose rights and today's limits are checked again. A setting that is no longer allowed or available answers 400 with the reason; nothing is changed or left out silently. A run shared by link gets new links with the same labels and lifetimes and new codes, answered once (its revoked links, and links an administrator added, are not made again). Answers like `POST /api/v1/workbench/runs`. |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}?tz=…` | the sandbox run viewer's shell for one sandbox analyzer of a run (apiary-dashboard#612, steps 1 and 1a), every value written out: the header (the sample's name from the applied run options, or the URL; MD5 and SHA-256; file type; the guest system; start; run time; network and control mode), the verdict banner (risk score above 70 malicious, above 40 suspicious, else no threats; a run that did not complete has none), the tags (file type, behaviour tags, ATT&CK ids), the Indicators link, the Download sample and Run again actions (each enabled or with the reason), the tabs (Processes, Browser data, Actions) and the bottom panel's sections (Network: HTTP, Connections, DNS, Threats; Files; Debug) with their counts and a note where the capture does not record a thing, the status line (the newest IDS alert of severity 1 or 2, with its offset from payload start) and the Key findings matrix (processes, signatures, network threats and ATT&CK techniques by malicious / suspicious / key, each non-zero cell with the view and "only important" filter a click applies). The process count is the payload's tree: processes the capture tagged `origin: sample` and everything they started; payload start (`t0`) is the first of them until the capture records the launch. Scoped like the run view, and an administrator's read only (`ADMIN_READ_ROUTES`). Since step 6 it also carries `timeline`: CPU and RAM (not captured yet, capture need 3), the guest's screen recording (`/api/run-recording/…`, duration and start from payload start) and the screenshot frames (`/api/run-artifact/…/shot-NN`, each placed from payload start). |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/results` | the run viewer's Results menu (apiary-dashboard#612, step 1b): Quick analysis, Deep investigation and Other formats, each entry with its state (`ready`, `on_request` for the local model's summary and Sigma rules, or `unavailable` with the reason), its address (the sandbox job's report pages, `/api/run-zip/sandbox/{job}`) and whether it downloads. The reports the backend does not generate yet name APIARY#4560. Administrator's read only. |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/network/{tab}/{row}?stream=…&page=…&all=…` | the run viewer's row detail dialogs (apiary-dashboard#612, steps 3a, 3b, 3d); `row` is the row's `detail` cell, its place in the whole table (the Network, Files and Debug tables carry it, and their row ids, unchanged under a filter). `threats`: **Threat details**, the IDS alert with its class badge and severity tone, signature, `src ⇄ dst`, time from payload start, SID and rev, transport and app protocol, the separate addresses and ports, the flow's packets and bytes per direction, the community id, the rule's metadata, the rule text (not exported yet, capture need 31) and the connection row its stream button opens. `http`: **Request details**, a gateway flow's request (URL, protocol, method, time, client, server, TLS, SNI, every header, body) and response (status, every header, body), each body as text or a hex dump (first 4 KiB, with its size); on routes without the gateway, the fields the IDS logged and what is not kept. `connections`: **Network stream**, the connection's kept bytes (`<job>.stream-<conn>.jsonl`) as Send/Recv chunks with size and offset, each as hex lines (offset, hex, ASCII; first 4 KiB) and text, 10 chunks a page or `all=true`; several kept streams to the destination are `stream=N` ("N of M"); TLS fingerprints are not computed yet; a Linux run keeps no streams (APIARY#4568). 404 for another tab or a row outside the table. Administrator's read only. |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes?q=…&important=…&page=…` | the run viewer's process tree from payload start (apiary-dashboard#612, step 2). The payload's processes (`origin: sample` and everything they started; a Linux run's traced tree as a whole; without a tree, the processes in the `ps` listing after the run that were not in the one before) nested depth-first, each with PID, image name and path, command line, start offset from payload start, user, integrity, a spawn badge from the parent (WMI, COM, service host, service, scheduled task, shell, script host, command shell), counters (files and registry matched by image until events carry a PID; network not attributed yet) and an `important` flag with its reason (the payload's first processes, script hosts / shells / living-off-the-land binaries, or processes that wrote files or registry values). `q` keeps the processes whose PID, full image path or command line match, `important=true` the important ones, each with its ancestors. 100 rows a page; a node whose parent is on an earlier page is a root marked `continued`. Administrator's read only. |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes/{pid}` | one process of the viewer's tree for the details drawer under it (apiary-dashboard#612, step 2a): its facts written out (PID, parent, image, command line, start offset, user, integrity, how it was spawned, the important flag and why, its counters), its score and behaviours as the process detail computes them (below) and the switch into the process detail. 404 for a PID outside the payload's tree. Administrator's read only. |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes/{pid}/detail` | the run viewer's "Advanced details of process" (apiary-dashboard#612, step 7): `[PID] image` and the full path; the navigation (Main information, Code signing, Process dump, and the Events tables with their counts or `not_captured` / `not_attributed` and the capture need); the score; user, SID, integrity, start offset, parent; company/description/version (not captured, need 13); the command line; the lifetime bar (start from payload start; the exit is not captured, need 12, so it runs to the run's end); the behaviours grouped by severity (Warning, Other) and ATT&CK technique (with its attack.mitre.org link and count) and as a flat Deep list; code signing and process dumps (not captured, needs 13 and 15). Until the capture records per-process detections (need 6), the behaviours come from the process's own record: how it was started (rundll32/regsvr32/mshta proxy execution, PowerShell encoded or downloading, cmd, Windows Script Host, `schtasks /create`, certutil download/decode, BITS transfer, curl/wget, `sh -c`), the files its image wrote (a Startup-folder drop is T1547.001) and the registry values its image changed (a Run key is T1547.001, the rest T1112), matched by image until events carry a PID (need 1). The score adds 30 per warning and 5 per other behaviour, at most 100 (above 70 malicious, above 40 suspicious); a process started by a user inside the VM, and what it started, has no verdict and is left out of the Actions tab and Key findings (T1204.002 only when it opened the sample). The shell's Key findings count malicious and suspicious processes by this score. Administrator's read only. |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes/{pid}/events/{kind}?from=…&to=…&q=…&view=…&page=…` | one events table of the process detail (step 8): `files`, `registry`, `sync`, `http`, `connections`, `threats`, `modules`, `debug`. Each row's time from payload start (`BEFORE` / `+N ms`), an operation badge (CREATE, WRITE, DELETE, …), the object and value; `view=raw` gives each row's record as captured. `from`/`to` (ms from payload start) pick the slider's segment; the answer carries the segment's bounds, step and labels, and rows without a time are left out while a segment is picked. Kinds the capture does not record per process answer an empty table with the capture need. 100 rows a page. Administrator's read only. |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes/{pid}/behaviours/{behaviour}?event=…` | the Behavior activities dialog (step 9): one evidence event of a behaviour (time from payload start, source, operation, object, value, and the raw record), its place (`N of M`) and the neighbours; and the AI Sigma rule tab: the local model's Sigma rules for the run (`gpu-job-queue` `sandbox-report-sigma-sandbox-{job}`) tagged with the behaviour's technique, each with its own-run/baseline gate result (#4417), or why there are none. Administrator's read only. |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/network/{tab}?q=…&important=…&page=…` | the run viewer's Network section (apiary-dashboard#612, step 3), one tab as a display region: `http` (the TLS-intercepting gateway's flows on the mitm route, else the HTTP requests the IDS alerted on), `connections` (with the process the guest named), `dns` (the names resolved), `threats` (IDS alerts with offset from payload start, severity, class, signature, connection and protocol). `q` keeps rows with a matching cell, `important=true` the serious alerts (severity 1–2) and the rows they touch; 100 rows a page. `captures` lists the host and guest PCAPs and the TLS key log with their download links, and the per-process PCAP as not captured yet. The shell's tab counts come from the same tables. Administrator's read only. |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/files?q=…&important=…&page=…` | the run viewer's Files section (apiary-dashboard#612, step 4): every file the guest created, changed or deleted (Windows `files_written` with time from payload start, operation, writing process and origin tag; Linux/Android `changed_files` with size and modification time; the Android runner's content previews), with tags (origin, executable or script, alternate data stream). `important=true` keeps what the sample wrote, runnable files, streams and previewed files. 100 rows a page, display-region shape. Administrator's read only. |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/debug?q=…&important=…&page=…` | the run viewer's Debug section (step 4): the guest's output line by line (each stdout section the runner printed, logcat among them, and stderr) with section, line number and text. `important=true` keeps the lines naming an error, exception, denial or crash and the marker-file proofs. The shell's Files and Debug counts come from the same rows. Administrator's read only. |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/pages?q=…&important=…&page=…` | the run viewer's Browser data tab (apiary-dashboard#612, step 5): the pages a URL run's browser opened, read from the run's web-page analysis file: title, URL as text (never a link), first seen from payload start, verdict, counts, the first screenshot (`/api/run-artifact/…/shot-NN`) and the link into the web-page analysis. Domain age, registrar and registrant come from the RDAP cache only (no lookup is started); until the enrichment has them they read "Not yet enriched". 20 pages a page. Administrator's read only. |
| `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/behaviours?q=…&important=…&page=…` | the run viewer's Actions tab (step 5): the behaviours detected during the run, highest priority first: the web-page analysis's detections for URL runs, the behaviours of the payload's processes as the process detail computes them (a warning is medium priority, the rest low; user-started processes left out), and the ATT&CK techniques the run named. The shell's Actions count is the number of these rows. Display-region shape. Administrator's read only. |
| `GET /api/v1/payloads/{hash}/static?strings_page=…&tz=…` | one payload's whole static analysis in one read, as display regions for the Static tab (apiary-dashboard#596): file type and hashes (SHA-1 and MD5 over the mirrored bytes), the hex preview, risk/entropy/packing and rule matches from the newest deterministic run, YARA with each rule's details, indicators, the printable strings (100 per page), and from the Ghidra / Static tools document FLOSS, capa, LIEF, embedded artifacts, crypto constants, the run and the AI triage. A region with no record says so. |

Create, recipe-save, retry, and cancel outcomes use the existing dashboard audit sink. Audit fields name the contract fields but do not copy payload content, prompts, model replies, filenames, credentials, or tool output.

## Model-status adapter

`/var/lib/honeypot-ghidra/model-status.json` remains root-owned mode `0600`. `honeypot-model-status-adapter.service` reads and re-validates it, strips every field outside schema v1, and serves only `GET /v1/status` over `/run/honeypot-model-status/status.sock`. The dashboard is expected to mount that runtime directory read-only and use `MODEL_STATUS_SOCKET=/model-status/status.sock`. There is no TCP listener and no write, pull, replace, promote, prompt, or model-selection route.

> **Undetermined:** `MODEL_STATUS_SOCKET` has no occurrence anywhere in the Rust backend, the compose files, or `.env.example` as of 2026-09-27 — the adapter half of this contract is real and installed, but the consumer side is not visible in the repository. Treat the socket wiring as intended-but-unwired rather than working, and confirm before relying on the advisory model-health field the registry returns.

Re-run `sudo Xore-Inc/apiary-analysis:ghidra/install-analysis-host.sh` to install or update the adapter. Its failure only displays `unavailable`; it never disables a worker.

## Deployment, backup, and rollback

Recipes, runs and comparisons live in Elasticsearch (`dashboard-workbench-recipes-v1`, `dashboard-workbench-runs-v1`, `dashboard-workbench-comparisons-v1`), not `scripts/backup-state.sh` and not on the `dashboard-state` volume. Recipes are exported into the essentials backup by `scripts/es-operator-state-backup.py` (#3323) — the "ES snapshot process" this used to claim covered them has not existed for some time and never succeeded while it did; runs are derived from a recipe and are re-runnable, so neither they nor the comparisons that hold them together are exported. The workbench requires a configured `es *esClient`; without one it reports unconfigured rather than falling back to local storage.

Deploy the dashboard normally after merging. Rollback is additive and safe:

1. deploy the previous dashboard image;
2. optionally disable `honeypot-model-status-adapter.service`;
3. leave the workbench indices in Elasticsearch untouched (a rolled-back pre-workbench dashboard does not see runs created after the rollback).

The old `/ghidra/submit` and `/sandbox/submit` routes remain compatible. No worker or native result schema is changed by the workbench.

## Limitations

- Backend-specific settings appear only after the backend implements a typed request contract. The current empty-marker workers cannot truthfully accept duration/profile, report-stage, evidence-budget, or artifact-policy choices, so the UI does not pretend they can.
- A sandbox request already claimed by the host cannot be cancelled from the dashboard.
- Shared-GPU fairness and collision/soak validation remain tracked by #84; the registry exposes the concurrency class and does not bypass serialization.
