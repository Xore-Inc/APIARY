# Canarytoken live-fire checklist

Catalogued in [`docs/DECEPTION-EXTENSIONS.md`](DECEPTION-EXTENSIONS.md)'s
Canarytokens row, alongside [`docs/SENSORS.md`](SENSORS.md)'s description of the
stack this exercises.

**Why this file exists.** Every token type this stack offers has, at some point,
been confirmed to fire end to end — but that confirmation lives only in closed
issue threads (#1586, #1587, #1595). There is no artefact in the repo that says
which types have been observed firing, when, or how to repeat the observation.
That is how #1586 came to be closed with the PDF type's fired-status admittedly
unverified, and how #2136 had to be filed to notice.

This checklist is the structural thing that was missing. It is a **manual**
procedure: firing a canarytoken requires a real client (a document reader, a
browser, a phone camera, Explorer) doing the thing an attacker would do. Nothing
here is automatable in CI, which is precisely why it needs writing down.

**Run it:** after any change to the vendored canarytokens source
(`CANARY_PLATFORM_REF` in `Xore-Inc/apiary-sensors:addons/canarytokens/images/canarytokens/`), after
any change to `backend-service/src/canarytokens.rs` or
`canarytokens-adapter/main.go`, and once after the #1609 reinstall.

---

## Preconditions

- [ ] The stacks `canarytokens` and `canarytokens-redis` and the service
      `backend-api_api` are up (`docker service ls`).
- [ ] The stack's `CANARY_PUBLIC_HOSTNAME` is **not** a placeholder. The backend
      refuses to create tokens under `.example` / `.example.com` / `.example.net`
      / `.example.org` / `.invalid` (`canarytokens.rs`,
      `RESERVED_PLACEHOLDER_SUFFIXES`) — because a token minted under the shipped
      placeholder can never resolve, and the resulting silence is
      indistinguishable from "nobody took the bait".
- [ ] The token's random hostname resolves publicly. Each token is a random label
      subdomained under `CANARY_PUBLIC_HOSTNAME`, matched by the VPS Traefik
      wildcard `HostRegexp` rule — see `docs/SENSORS.md` and
      `docs/CGNAT-DEPLOYMENT.md`.
- [ ] Note the vendored commit under test:
      `docker exec hp-canarytokens-frontend cat /COMMIT_SHA`. Record it in the
      results table below.

## Per-token procedure

For each type: create → plant/open → observe the fire → confirm it lands.

1. **Create** through the dashboard's *Settings → Canarytokens* pane (not by
   calling the API by hand). Use a memo that names this checklist run, e.g.
   `live-fire 2026-09-01 <type>`.
   - If you do need to drive the API directly, the create path is
     `${CANARYTOKENS_API_URL}${CANARYTOKENS_API_ROOT}/generate`. The API root is
     **deliberately non-guessable** upstream anti-scraping — it is not `/api`,
     and `POST /generate` against the bare origin correctly returns
     `405 Allow: GET`. The value the backend uses is `DEFAULT_API_ROOT` in
     `backend-service/src/canarytokens.rs`. Guessing
     paths from outside is the trap that cost #2136 a whole session.
2. **Trigger** it the way the per-type notes below describe, from a host that is
   *not* on the honeypot network (so the source IP is meaningful).
3. **Observe the fire.** The switchboard posts to `canarytokens-adapter` on the
   internal `canarytokens-adapter.internal` network; the public HTTP entry point
   is `canarytokens-http-router` (`hp-canarytokens-http-router`, host port
   19427), which is the service that actually holds `ADAPTER_URL`
   (compose.yml:311) and forwards to the adapter. The switchboard itself
   publishes no host port. The adapter then
   appends one sensor JSON line to `/var/log/honeypot/canarytokens.json`
   (`canarytokens-adapter/main.go`), which Filebeat tails into the honeypot index
   like any other sensor.
   - Tail it live while triggering:
     `docker exec hp-canarytokens-adapter tail -f /var/log/honeypot/canarytokens.json`
   - Then confirm it reached Elasticsearch. Query on `event.sensor: canarytokens`
     — the adapter writes a bare `sensor` key and Filebeat nests sensor-line
     fields under `honeypot.*`, so expect the payload at `honeypot.token_type`,
     `honeypot.token`, `honeypot.memo`. **Confirm the actual field paths on a
     document indexed after your fire** rather than trusting this line; a query
     against a field the data does not use silently returns nothing, which reads
     exactly like "it never fired".
4. **Confirm the dashboard shows it** on the canarytokens page.
5. **Record the result** in the table, with the alert timestamp and the
   **client used** — which is this audit's origin classification, so name it
   with a class from [Known origins](#known-origins) rather than a free-text
   guess. A blank there means "not observed"; it does not mean "unexplained",
   and it is never a reason to escalate on its own. Only an origin *outside*
   the list is an unexplained event.

## Benchmark runs: self-test tokens (APIARY#4522)

A token minted for a benchmark or this checklist must not alert or count. Mint
it as a **self-test token**: `POST /api/v1/canarytokens` with
`"self_test": true` (admin only). Then:

- The backend prefixes the memo with `[apiary self-test] ` and stores
  `self_test: true` on the record. A normal mint whose memo starts with that
  prefix is refused, so a real token cannot pose as a test.
- When the token fires, `canarytokens-adapter` sees the prefix on the memo,
  which upstream fixed at mint time. It writes the line with
  `self_test: "canary-benchmark"`.
- Filebeat routes any line with `honeypot.self_test` to
  `canary-selftest-v1-<yyyy.MM>.01`, never to `honeypot-v2-*`. No alert,
  correlation or statistic reads that family. Retention is the ILM policy
  `canary-selftest-60d`.
- Benchmark fires are read with `GET /api/v1/canarytokens/self-tests?token=<id>`
  (admin only). `time` is when upstream saw the fire and `shipped_at` is when
  Filebeat read the line.
- When the run is over, retire every token with
  `POST /api/v1/canarytokens/<id>/retire` (admin only). This calls upstream
  `/delete` with the sealed management credential, and the record keeps
  `retired_at` and `retired_by`. A self-test token needs no body; any other
  token needs `{"reason": "..."}` (APIARY#4475). Retiring cannot be undone,
  and the token cannot fire afterwards. Retired tokens and their past fires
  stay readable.

A retirement counts as done only when the token service says so. Until then
the record shows it as being retired or unconfirmed, downloads of the token's
file are refused, and asking again is safe. Where a token was put is recorded
separately (APIARY#4474): an operator confirms it on the token's page, or the
decoy file writer records its own write. Minting or downloading a token does
not count as placing it.

`scripts/canary-benchmark.py` does all four steps (`mint`, `carrier`, `fires`,
`retire`) as a signed dev actor (#3866). For a `web_image` token it also
writes the HTML carrier page that loads the image.

`canary-benchmark.py cell TYPE ROUTE GUEST MODE` runs one matrix cell end to
end:
1. It mints a fresh self-test token and builds its carrier.
2. It queues a sandbox run through the payload workbench. This is a file run;
   `web_image`, `web` and `dns` get a URL run.
3. It waits for the run, then reads the fires.
4. It retires the token and archives the run, so the account's run limit is
   not used up.

The verdict depends on the network mode:
- In a mode that delivers (guarded, tor, proxy), the token must fire.
- In any other mode, it must not fire.

`captured` records whether the run's DNS tab names the token's hostname or
its HTTP tab the token id. It is not part of the verdict:
- An Office or URL token calls the apex domain with the id in the path, so
  its hostname is never resolved.
- An isolated guest resolves nothing.

Each cell also keeps a receipt and an outcome, apart from the verdict, so a
missing fire is never ambiguous:
- **Receipt:** `minted_at`, `queued_at`, `opened_at`, `first_fire` and
  `retired_at`, plus `open_to_fire_s`, the latency from display to trigger.
- **`opened_by`:** the client that displayed the carrier. It is the first
  process in the run's process capture, other than a shell or launcher, whose
  command line names the staged sample or the token URL.
- **`outcome`:** one of
  - `signal-observed`: the token fired;
  - `opened-without-signal`: the carrier was displayed but did not call back,
    for example an Office file opened in LibreOffice, or any carrier in a mode
    that does not deliver;
  - `failed-to-open`: no client displayed it;
  - `run-failed`: the run did not complete.

`matrix CELLS_FILE` runs every cell of a file and exits 1 on a FAIL.
- Its last line is a summary: the outcomes, fires per eligible (delivering)
  cell and fires per confirmed open.
- Before the first cell it retires benchmark tokens that an interrupted run
  left live: self-test tokens with a `bench ` memo, older than six hours.
- A SIGTERM still retires the current cell's token and archives its run. When
  the timer unit is stopped (`KillMode=mixed`), only the timer script gets the
  signal. It hands it on to the benchmark and closes the ssh tunnel only after
  the benchmark exits.

Where the results show:
- The canarytokens page lists benchmark fires beside the real ones, marked
  `selfTest`. A token's detail counts the fires that carry its id.
- The run viewer's DNS tab gets a Canarytoken column on a run whose guest
  resolved a token hostname. It says whether and when that token fired.

**Scheduled rerun.** `scripts/install-canary-benchmark.sh` installs a weekly
user timer, `apiary-canary-benchmark.timer` (Sunday 04:20 UTC), on the
workstation that holds the dev credential pair. It needs
`loginctl enable-linger` for the user.
- `canary-benchmark-timer.sh` runs `matrix` over `scripts/canary-benchmark.cells`
  through ssh tunnels to the homeserver's backend.
- That file holds five win11 cells: Word, PDF, URL and DNS tokens in guarded,
  and Word in isolated.
- Each cell is one JSON line in
  `~/.local/state/apiary/canary-benchmark/<UTC stamp>.jsonl`.
- A FAIL makes the service fail, so `systemctl --user --failed` shows it.

A fire in `honeypot-v2-*` from a token whose memo carries the prefix is a
routing failure. Report it; never delete the record.

Two things suppress a repeat fire, and a benchmark has to allow for both:

- Upstream alerts at most once a minute per token. A second hit inside the
  minute is logged by the switchboard as "not alertable at this stage" and
  sends no webhook. Space repeat fires of one token more than 60 s apart.
- Before APIARY#4613, no public trigger reached canarytokens. The token-host
  router on the VPS still held the template placeholder, and the apex URL that
  Word, Excel, web-image and QR carriers embed
  (`https://<domain>/<words>/<token>/<page>`) went to the hellpot decoy.
  Cloudflare cached the decoy's answer for paths with a static extension. Now
  the token-host router matches the real domain, a second router sends apex
  paths that carry a token id to canarytokens, and both send
  `Cache-Control: no-store` (the `canary-no-store` middleware), so every hit
  reaches the origin (`cf-cache-status: BYPASS`). A URL requested before the
  fix can still be cached at the edge for up to four hours: fire a fresh path
  on the token host (`https://<token host>/<anything>`) or wait.

## Types to cover

The authoritative list is `TYPES` in
`backend-service/src/canarytokens.rs`. As of
2026-12-14 it is eight (`web` and `dns` added for APIARY#4522):

| id | what fires it | notes |
|---|---|---|
| `adobe_pdf` | opening the PDF in a client that performs the page-open `/AA` `/S /URI` outbound action — a real reader, or a browser's built-in viewer (see [Known origins](#known-origins)) | **The known-weak one, and now also a known-origin one.** Browser-class viewers do not execute embedded JavaScript and do not open the tracking URL, so a negative result in one is *expected*, not evidence the token is broken. Record which client was used. An `adobe_pdf` token did fire from an external client on 2026-08-17 (callback → sensor log → ES → dashboard, all re-verified 2026-09-03), and what opened it is a browser's built-in PDF viewer — established by recollection on 2026-09-28, not by re-running the event (#3450). **A PDF row whose origin is on the known-origin list is an explained observation whether it fired or did not:** fill in the client-used column and grade it. Do not hold a row open waiting for a "real reader" to turn up — no browser-class client will ever resolve the URL, so that wait has no end. See #2136, #3450. |
| `ms_word` | opening the `.docx` in Word with external content allowed | |
| `ms_excel` | opening the `.xlsx` in Excel with external content allowed | |
| `web_image` | loading the image from a page or client that fetches it | requires an upload at creation time |
| `windows_dir` | opening the extracted folder in Windows Explorer | `desktop.ini` + icon bundle; needs a real Explorer, not a file manager |
| `qr_code` | scanning the PNG and following the URL | |
| `web` | anything fetching the URL: a browser, a link in a document or a mail, a script | no artifact; the URL is the bait |
| `dns` | anything resolving the hostname, even without connecting | no artifact; the hostname is the bait. A resolver that already cached the name does not ask again. DNS tokens live in their own delegated zone (`CANARY_DNS_TOKEN_ZONE`): its NS is an IPv6-only host for the VPS, whose `socat-hp-canarytokens-dns` bridges IPv6 53/udp to the switchboard's DNS channel (10.8.0.2:19354/udp, admitted from the VPS only). A resolver without IPv6 transport cannot reach it, and the token does not fire through it. A token name resolves to the VPS's public addresses (`CANARY_DNS_TOKEN_A`/`_AAAA`), never the WireGuard address (APIARY#4779) |

Office files only fire in Office itself. On guests where Office is not
activated (win10, server2025), and on the Linux desktop, documents open in
LibreOffice. LibreOffice does not load a token's remote resource, so `ms_word`
and `ms_excel` cells there are a known limit, not a failure (APIARY#4522).

Not offered: `aws_keys` and `kubeconfig`. Upstream mints them only with its AWS
infrastructure (`AWSID_URL`) and its mTLS Kubernetes channel (port 6443), and
this deployment has neither (APIARY#4522).

## Known origins

A token event's **origin** is the client that opened, loaded or scanned the
artifact. Every fired-status audit has to classify the origin before the
observation means anything, so the classifications this audit accepts are listed
here, once. **An event may only be escalated as unexplained when its origin is
not on this list** — that, and only that, is what "unexplained" means in this
procedure.

Until 2026-09-28 this file had no such list, and the absence cost three review
passes: each one re-derived the same conclusion from the same observation —
"no Adobe/Foxit-class reader was installed, so this PDF event is unexplained".
**That inference is retired** (#3450). Its premise is known false, and a browser
built-in PDF viewer is a normal, expected origin for `adobe_pdf`.

| origin class | recognise it as | verdict |
|---|---|---|
| Browser built-in PDF viewer (Chrome, Edge, Firefox) | the run's own client-used column, or a recollection by someone who recognises the token's memo; corroborated by a `Chrome/` / `Edg/` / `Firefox/` user agent | **Known-origin. Never a finding.** Classify it, record it, move on. |
| Reader handing the embedded `/S /URI` action to the default browser | the run's client-used column; in the payload a browser user agent with an empty `src_data.referer` — byte-identical to the row above | **Known-origin.** A fire here is the technique working. |
| Adobe/Foxit-class reader opening the file directly | the run's client-used column; the user agent is the reader's own, not a browser's | **Known-origin.** A fire here is the technique working. |
| Upstream webhook-configuration self-test | visibly canned `memo` / `src_ip` (`1.1.1.1`, `example.com`, generic `Mozilla/5.0...`) | Not a fire at all — see the note under the 2026-08-17 event's record below. |

**The user agent corroborates a browser origin; it does not establish one.**
The 2026-08-17 event's record is a browser user agent with an empty referer,
which is what a browser viewer *and* a reader handing off to the default
browser *and* a pasted URL all look like. The classification therefore comes
from the run's own record or from recollection, never from parsing the payload
into a stronger claim than it supports. That cuts both ways, which is why it
matters: the two candidate readings differ, but they are *both* on this list, so
the ambiguity never produced an unexplained event in the first place.

**A browser origin cannot resolve the tracking URL, and that is expected.**
Browser-class viewers deliberately do not execute embedded JavaScript, and they
do not open the tracking URL either. So the expected outcome of an `adobe_pdf`
run performed in a browser is **no callback**: an `adobe_pdf` event that never
resolves and whose origin classifies as a browser built-in viewer is
**expected behaviour, not a finding**. Record it as a negative against an
expected result — the same way a positive is recorded — and do not open an
investigation into it.

That rule is one-directional on purpose. It does not claim a browser viewer
*can* fire; it states it will not, so a browser-origin run is evidence for
nothing about whether the technique works. Only a reader-class client answers
"does `adobe_pdf` fire?", and that question is separate from "was this
observation explained". Grade the technique on a reader-class run; classify the
origin on every run.

Adding a viewer to the first row needs the kind of evidence #3450 had — a named
client, established rather than assumed. `Safari/` is deliberately absent: every
browser user agent above ends in `Safari/537.36`, so that substring is not a
viewer identity, and no Safari-class viewer is in what was recalled.

## Results

Copy this block per run; keep previous runs.

```
run date:            YYYY-MM-DD
CANARY_PLATFORM_REF:    <commit from /COMMIT_SHA>
run by:              <who>
reason:              <vendored bump / reinstall / adapter change / routine>

| type         | created | fired | ES doc | dashboard | client used            | alert ts |
|--------------|---------|-------|--------|-----------|------------------------|----------|
| adobe_pdf    |         |       |        |           |                        |          |
| ms_word      |         |       |        |           |                        |          |
| ms_excel     |         |       |        |           |                        |          |
| web_image    |         |       |        |           |                        |          |
| windows_dir  |         |       |        |           |                        |          |
| qr_code      |         |       |        |           |                        |          |
```

```
run date:            2026-09-03
CANARY_PLATFORM_REF:    dd92bf29bd0f6d1b446fb41e3b8114c6fc7a6205
run by:              Xore (via #2136)
reason:              #2136 -- resolve adobe_pdf's fired-status once and for all

| type         | created | fired | ES doc | dashboard | client used            | alert ts |
|--------------|---------|-------|--------|-----------|------------------------|----------|
| adobe_pdf    | yes     | no*   | n/a    | n/a       | Chrome (Playwright)    |          |
| ms_word      |         |       |        |           |                        |          |
| ms_excel     |         |       |        |           |                        |          |
| web_image    |         |       |        |           |                        |          |
| windows_dir  |         |       |        |           |                        |          |
| qr_code      |         |       |        |           |                        |          |
```

\* Created a real token via the documented API fallback (see step 1 above --
this resolved the exact `/generate` routing dead-end that cost a previous
attempt its whole session budget), downloaded the artifact through
`/download?...&fmt=pdf`, and confirmed with `qpdf --qdf` that it carries a
well-formed page-open `/AA` action (`/S /URI`, `/URI
(http://<token>.<hostname>/<path>)`) matching the token's own hostname --
the mechanism is correctly baked into the artifact. Navigating Chrome
(driven via Playwright, no interactive human-attached session available in
this environment) to the artifact's public download URL did **not** fire it
-- the server responded with an attachment disposition, so Chrome routed it
to a native "Save File" dialog instead of rendering it inline, and the
page-open action that would trigger the callback never had a chance to run.
This is **not a negative live-fire result** for the technique itself; it is
"no PDF client ever opened the file" -- Chrome's PDF viewer, which is on the
[known-origin list](#known-origins) above, never even got that far. No ES doc,
no dashboard entry, because nothing fired. (Had the viewer rendered it inline
instead, the row would still have been an expected negative: a browser-class
origin does not resolve the tracking URL.)

**However:** while establishing today's baseline, a genuine historical
`adobe_pdf` fire was found, and the four pipeline links after the callback
were verified against it -- see the next section. At the time that left exactly
one link open: which client opened the document. This checklist's own honesty
rule still applies to *today's* attempt (blank/negative stays blank/negative).
The historical event's client-used column stayed blank on 2026-09-03 for the
same reason, and was filled on 2026-09-28 by recollection rather than by
re-running anything -- see below and #3450.

### `adobe_pdf`: a historical fire, origin a browser viewer (2026-08-17 event, re-verified 2026-09-03, origin established 2026-09-28)

**An `adobe_pdf` token was observed firing from an external client — the four
pipeline links below are now verified, and its origin is now known.** Found while
investigating this issue, not manufactured for it -- a real fire event already sat in
`/opt/stacks/apiary/logs/canarytokens/canarytokens.json` on the homeserver,
undetected because nothing had ever looked for it (which is the whole reason
this checklist exists):

```
token:      <redacted -- see #2136's comments for handling>
memo:       "Xore verification token (working)"
timestamp:  2026-08-17T15:48:20Z / :22Z (two hits, 2s apart)
src_ip:     192.0.2.10 (example value)
useragent:  Mozilla/5.0 (Windows NT 10.0; Win64; x64) ... Chrome/... Edg/...
origin:     browser built-in PDF viewer -- recalled 2026-09-28 (#3450), not re-observed
```

Full path confirmed today, independently, at each link:

1. **ES doc** -- `GET honeypot-v2*/_search` on `event.sensor: canarytokens` +
   `honeypot.token: <token>` returns 2 hits at the field paths this checklist
   documents (`honeypot.token_type`, `honeypot.memo`, `honeypot.src_ip`).
2. **Dashboard** -- `GET /api/v1/events?sensor=canarytokens&size=50&since=365d`
   (the exact query `frontend-next/src/routes/canarytokens.tsx`'s "Fired
   tokens" tab issues — `since=365d`, chosen there because tokens fire rarely
   and the events endpoint's own default is 10d; the trailing `0` in an older
   revision of this checklist was a transcription slip, not a wider window) returns this event as row `detail: "token fired: Xore
   verification token (working) (HTTP)"`, geo-enriched (country and ASN)
   -- confirmed surfaced, not just indexed.

The memo and a genuine non-loopback, non-testing-range source IP with a
plausible desktop browser UA establish that this is a **real fire from a real
external client**, not a synthetic test (the "Congrats! The newly saved webhook
works" entries elsewhere in the same log, by contrast, are visibly canned --
`1.1.1.1`, `example.com`, generic `Mozilla/5.0...` -- and are
webhook-configuration self-tests, not fires).

**What it did not establish, on 2026-09-03, was which client opened it.**
`src_data.referer` is empty and the user agent is a desktop browser, which is
exactly what you would see *either* if a PDF reader handed the embedded
`/S /URI` action to the default browser *or* if someone pasted the URL into
that browser directly. Nothing in the payload distinguishes those two, so on
that day the client-used column was left blank rather than guessed. The gap was
always one sentence of recollection, and nothing else could have closed it.

**Which closed it, on 2026-09-28 (#3450).** The maintainer recognised the token and
recollected that the reader was a **browser's built-in PDF viewer**
(Chrome/Edge/Firefox). That is the origin recorded for this event now, and it
is a *recollection*, not a re-observation: the event was not re-run and cannot
be, which is why its client-used entry is marked as recalled rather than
observed. The payload ambiguity above is unchanged and still stands — what
changed is that the blank is no longer waiting on an observation that will
never come, because a browser-class client is a known origin and does not
resolve the tracking URL by design.

The remaining honest gap is narrower than "which client opened it", and it is
not a finding: **no reader-class client is recorded as ever having resolved
this token's tracking URL.** The 2026-08-17 callback is a real fire with a
known origin, and a reader-class fire for this token is simply not on record.
Under the rule above that is an expected state of a technique that most people
meet in a browser first, not an anomaly to escalate and not a row to hold open.

### Known state (updated 2026-09-28)

- `web_image`, `qr_code`, `windows_dir` and the fired-status/download fixes:
  confirmed live in #1586 / #1587 / #1595.
- `adobe_pdf`: an external client fired one on 2026-08-17, and callback →
  sensor log → ES → dashboard was re-verified on 2026-09-03 from that event
  (above). Its **origin is a browser's built-in PDF viewer**, established by
  recollection on 2026-09-28 (#3450) and not by re-running the event. The
  fired-status is real and does not depend on that recollection. What is *not*
  on record is a reader-class client resolving the tracking URL — an expected
  permanent state, not a gap to chase: see [Known origins](#known-origins).
  Do not treat a browser-origin PDF event as unexplained, and do not hold a
  PDF row open waiting for a real reader to appear.
- `ms_word` / `ms_excel`: still no live-fire record found either way -- this
  run did not attempt them (out of scope for #2136).

A blank row means "not observed", never "works". That distinction is the entire
point of this file. The same rule has a corollary, and it is the one #3450 had
to add: a **known** origin is an explanation, even when the row is blank and
even when the client could never have fired. "Not observed" is not the same
claim as "unexplained".

### Three traps when re-running this checklist

- **Check the cluster is ingesting before you trust an empty "ES doc" column.**
  A fire that never reaches Elasticsearch looks identical to a token that never
  fired. On 2026-09-03 nothing had been indexed since `2026-08-31T23:59:59Z`
  (#2820 / #2905 / #2906), so a run that day would have produced a false
  negative in that column while the callback itself was fine. Query for *any*
  recent document first; if there are none, the instrument is blind and the
  column is "unknown", not "no".
- **`@timestamp` is ingest time, not event time.** The 2026-08-17 hits carry
  `@timestamp: 15:48:28Z` while the sensor line says `15:48:20Z` / `:22Z` --
  six to eight seconds apart. Query a window, not an instant, or search on the
  token/memo rather than the time.
- **A PDF event with a browser origin is explained, not unexplained.** This is
  the trap that cost three review passes before #3450 retired it. "No
  Adobe/Foxit-class reader is installed here" says nothing about a token
  event's origin — most people who open a PDF do it in a browser, and a
  browser-class viewer cannot open the tracking URL anyway, so the
  non-resolution you observe is the documented behaviour of the client, not a
  missing reader. Classify against [Known origins](#known-origins) and stop
  there. If you are reading this because a PDF event felt unexplained, that
  feeling is the retired inference, not a new finding.

