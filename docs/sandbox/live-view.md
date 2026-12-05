# Sandbox live view and screen recordings (APIARY#4220, epic #4102 phase 4)

A run started with **Live video** (run option `live_video`) streams its guest's screen to the
run's owner or an admin while it runs, and records it for the report. With interactivity
**Analyst control in the live view** (`interactivity: live`, which needs live video) the
viewer also gets the guest's mouse and keyboard; the guest's own automated interaction (the
Windows orchestrator, CAPE's human module) is then off. Routes: the Windows sandbox, the Linux
sandbox (its text console; the display is only added for such a run) and CAPE. GHOSTS has none.

## Access path

```
browser (admin)                                   sandbox host (homeserver)
  │ 1. POST /_serverFn startLiveView ─► dashboard ─► backend-service-mounted
  │                                     POST /api/v1/workbench/runs/{id}/live
  │                                     owner or verified admin; viewer 403
  │                                     token = HMAC-SHA256(LIVE_VIEW_KEY, payload)
  │ 2. WebSocket /api/live-view (subprotocols: apiary-live.v1, <token>)
  │    ──► dashboard (Bun, server.ts): same origin, signed-in admin, token's actor = session user,
  │        caps (8 per server, 2 per session)
  │        ──► unix socket /run/apiary-live/sock/bridge.sock (mounted into hp-apiary-dashboard only)
  │            ──► honeypot-sandbox-live.service (live_bridge.py, root)
  │                checks the HMAC, the 60 s connect window, the one-time nonce, the kill switch,
  │                that the token's run is the run its route is running now
  │                (/run/apiary-live/active/<route>.json, written by the runner),
  │                then connects to the guest's VNC: the libvirt domain's display on 127.0.0.1
```

- The token never appears in a URL or an access log (it is a WebSocket subprotocol); it opens one
  connection within 60 s, names the run, the route, the actor and the mode, and its session ends
  at the latest after the run's duration plus the watchdog (at most one hour).
- No VNC port is reachable from any network: the guests' displays listen on 127.0.0.1, the bridge
  has no TCP listener (systemd `IPAddressAllow=localhost`), and its socket is group `apiary-live`
  0660 in a directory only the dashboard container mounts.
- **View** sessions get no input at all: the bridge parses the RFB stream and drops KeyEvent,
  PointerEvent and QEMU extended key events. **Interact** needs both the token's mode (granted by
  the backend only for a run started with analyst control) and the run's own state file; input
  is rate limited (250 events/s). Clipboard (ClientCutText, plain or Extended Clipboard) is always dropped. Encodings
  that would let a client send message types the bridge does not parse, and Extended Clipboard
  (which noVNC advertises; QEMU then sends caps and noVNC answers with a negative-length
  ClientCutText), are removed from SetEncodings; an unknown message closes the session.
- A session ends when the browser leaves, the guest stops (the runner removes the state file),
  the kill switch is engaged (`honeypot-sandbox-netctl kill`), or the session window ends.
- Every session is logged on the host in `/var/log/apiary-live/access.jsonl` (run, route, actor,
  mode, start, end, reason, bytes, input forwarded/dropped; never the token), and every token
  issued is logged by the backend (`target: live_view`).

## Recordings

`sandbox/live/recorder.py` takes `virsh screenshot` of the domain once a second and pipes the
frames into ffmpeg in a pinned container (`mwader/static-ffmpeg:9.1@sha256:dd09509d…`, no network,
read-only root, no capabilities, user 65534), which writes one VP9 WebM scaled to at most 720 lines.

- **Bounds:** `SANDBOX_RECORDING_MAX_BYTES` (default 64 MiB, never above 256 MiB, the stored-pcap
  cap) stops the file growing (ffmpeg `-fs`, the file stays playable); recording stops at the
  run's duration plus 300 s.
- **Where:** `<job>.screen.webm` beside the run's result in the route's export directory
  (`/var/lib/honeypot-windows-sandbox/export`, `/var/lib/honeypot-sandbox/export`; CAPE:
  `/var/lib/honeypot-cape/results/<sha>.screen.webm`), with its facts in `<job>.screen.meta`
  (JSON, deliberately not `*.json`: the importer and the Workbench reconcile read every `*.json`
  in those directories as a result). The result JSON carries only the facts (`recording`).
- **Serving:** `GET /api/v1/workbench/runs/{id}/recording/{analyzer}` (backend-service-mounted)
  streams the file in 64 KiB chunks with single byte ranges, in the same scope as reading the
  run; the dashboard proxies it as `/api/run-recording/{run}/{analyzer}` (admin only) and the run
  report plays it in the browser's own player. Nothing reads a recording into memory (#4209).
- **Retention:** the recording expires with the run's auto-delete; a run that keeps itself keeps
  its recording 30 days (Xore, 2026-12-02). The backend writes the date into the request
  marker (`recording_expires_at`), the recorder into the sidecar, and
  `honeypot-sandbox-recordings-purge.timer` deletes expired recordings hourly. A Linux run's
  purge request deletes its recording too.

## Install and configure

```sh
sudo sandbox/live/install-live.sh          # group, files, tmpfiles, key, ffmpeg image, units
sudo sandbox/live/install-live.sh --check
```

- The key: `/etc/apiary/live-view-key` (root 0600, generated once, never printed). Put the same
  value into `LIVE_VIEW_KEY` in the `honeypot-dashboard` project's `.env` (backend-service-mounted).
  Without it the token endpoint answers 503; recordings still work.
- The dashboard (`apiary-dashboard` compose): mount `/run/apiary-live/sock` at `/run/apiary-live`
  and add the `apiary-live` group's gid (`APIARY_LIVE_GID`), so its process can open the socket.
- The runners pick the live view up from `/usr/local/libexec/honeypot-sandbox/live/`; without it a
  run with live video goes on without stream or recording and logs why.
- `sandbox/windows/vnc-bridge/` (#805, static token, view only, not enabled) predates this and is
  superseded by it.

## Tests

`python3 -m unittest discover -s sandbox/live/tests` (token, nonce, state file, the RFB input
filter, whole sessions over real sockets with a fake VNC server, refusals, kill switch, recorder
bounds, purge); backend `live_view::tests`; dashboard `src/lib/liveView.test.ts`; live:
`e2e/live/live-view.ts`.

## Live workspace, control modes and automation profiles (#4338)

While a run with live video is going, its run page is a live workspace: the
guest screen in the centre, the run's live data around it. Everything below
runs on the sandbox host next to the live bridge, on the same unix socket.

### Live data (sandbox/live/live_feed.py)

The bridge serves two more protocols after its own token checks:

- `APIARY-FEED/1 <token>`: one JSON object per line until the run ends. The
  first line ("hello") lists every source with `live` true or the reason it is
  not available for this route (the page shows that reason instead of an empty
  tab).
- `APIARY-STREAM/1 <token> <connection id>`: one connection's data, both
  directions, message by message, read from the capture's start.

Feed tokens (kind `apiary-feed`) come from
`GET /api/v1/workbench/runs/{id}/live/feed?analyzer_id=` for anyone who may
read the run (a viewer only their own runs). Sources, all files the runner
writes while the guest runs, named in the route's active state (never in a
token, never chosen by the guest):

| Source | Windows | Linux | CAPE |
|---|---|---|---|
| Connections, DNS, plaintext HTTP, TLS server names, streams | guest tap capture `guest.pcap` (full frames) | bridge capture `network.pcap` | not live (CAPE's own PCAP after the run) |
| Decrypted HTTPS | mitm mode / TLS interception (`netgw/mitm/flows.jsonl`) | same | not live |
| Processes, files | after the run (Sysmon; no live guest channel by design, #490) | guest monitor on the serial console (`guest-monitor.py`) | after the run |
| Suricata alerts | no sensor on the sandbox bridge yet | same | same |
| CPU, memory | `virsh domstats` | same | same |
| Actions | `actions.jsonl` (live_control.py) | same | none |

Bounds: per-connection stream buffers (512 KiB in the feed, 4 MiB in the
stream viewer), 4000 connections, 200,000 events per session, 256 KiB per line,
files read incrementally. The bridge sends with blocking writes, so a slow
reader slows the file reading; nothing queues without limit. The dashboard's
relay (`/api/live-feed/...`) pauses the socket above 1 MiB buffered.

### Control modes (run option `control_mode`)

- `automatic` (default): the automation drives; nothing is controllable.
- `manual`: the analyst drives from the start; after `idle_fallback_seconds`
  (default 120) without analyst input the guest's automation takes over.
- `hybrid`: the automation drives; the analyst takes control and hands it back.

Manual and hybrid need live video and analyst control. Their session ends on
this host: the guest observes up to its cap (duration + `extend_max_seconds`
+ boot allowance) and stops when told. **Add time** extends the session up to
the cap; **Stop** ends it now; collection runs as usual. CAPE has no control
modes (its timer and human module are its own).

`POST /api/v1/workbench/runs/{id}/live/control` mints a single-use control
token (kind `apiary-ctl`, one action: `take`, `release`, `extend` with
seconds, `stop`) for the run's owner or a verified admin, never a viewer. The
bridge queues it to `/run/apiary-live/control/<route>.requests.jsonl`;
`live_control.py` (started by the runner, the only writer of the control state
and of the run's `actions.jsonl`) applies it and tells the guest with keys the
browser can never send (the bridge drops them, with the lock keys and the LED
pseudo-encodings):

| Key | Meaning |
|---|---|
| F13 | the analyst drives; the automation pauses |
| F14 | the automation drives again |
| F15 | stop: end the observation, collect, shut down |

The Windows guest's version 3 orchestrator (`windows/orchestrate/guest-orchestrator.ps1`,
staged into the run's overlay for runs with live video or a profile) counts
them with a low-level keyboard hook that ignores injected input, so a
sample's SendInput cannot fake them. The Linux guest monitor reads them from
the PS/2 keyboard's evdev device only. In an interact session the bridge
forwards the analyst's input only while the control state says the analyst
drives.

### Automation profiles (backend automation_profiles.rs)

Team resources in `dashboard-automation-profiles-v1`: actions (click through
installers and dialogs, extra button labels, move the mouse, scroll, type a
note, open documents, enable macros, browse up to five URLs), timing (start
delay, step interval), companion analyzers, and the payload types the profile
is the default for. Built-ins: Installer click-through (PE), Document reader
(document, email), Web user (URL), Present user (ELF). `automation_profile:
"auto"` picks the type's default when the run is created; the profile's
actions are then embedded in the run options (never a reference). Reboot is
refused for now: both guests collect once per boot.

The Windows guest runs the profile in its orchestrator; the Linux guest's
automated user is the interaction module (`guest-interact.py`); CAPE keeps its
human module. Every automation step lands in `interaction.log` and every
control change in `actions.jsonl`; both go into the run report's Actions.

## Recorded replay and web-page analysis (#4338 addendum 2)

When a run with live video ends, the Windows runner records what its live
feed showed, so the same workspace page replays it beside the screen
recording, time-synced to the video:

| File (export dir) | What | Bound |
|---|---|---|
| `<job>.feed.jsonl` | the run's feed (`live_feed.record_feed`): hello (`recorded: true`, first and last event), every event ordered by time, `end` | 48 MiB |
| `<job>.stream-<conn>.jsonl` | one TCP connection's bytes, message by message (the stream viewer's format, `live_feed.dump_streams`) | 300 connections, 1 MiB per direction, 64 MiB per run |
| `stats.jsonl` (run dir) | the guest's CPU and memory every 2 s while it ran (`live_feed.stats_logger`), replayed as the CPU/RAM series | one line per sample |

A URL run also gets its dynamic web-page analysis:

| File | What |
|---|---|
| `<job>.webpages.jsonl` | pages (from the target's first navigation on), per page: verdict, detections with severity and evidence, statistics, the parsed URL, the upstream certificate chain and whether it verifies, DNS A/AAAA answers with country, DOM snapshots and diffs against the served HTML, technologies with confidence, screen frames; plus every intercepted request with all headers (HTTP/2 pseudo-headers included) and where its bodies are |
| `<job>.bodies.bin` | the decoded request and response bodies the requests point into (offset, length); 4 MiB per body, 64 MiB per run |
| `<job>.shot-NN.png` | each kept screen frame on its own (the screenshot timeline) |

Where the data comes from, all captured inside the run, nothing fetched
afterwards:

- **Gateway flows.** `webpage_mitm.py` reads the interception gateway's flow
  dump (`netgw/mitm/flows.mitm`) inside the gateway image (`docker run
  --network none --read-only`, its mitmproxy venv): every exchange in full and
  the certificate chain each upstream server presented. The gateway runs with
  `ssl_insecure` (it must reach broken sites too), so the chain is verified
  here, against certifi's Mozilla roots, for the name the guest asked for.
  Needs the mitm mode or guarded with TLS interception.
- **DOM snapshots.** The Chromium URL launcher (Edge, Chrome) starts the
  browser with a DevTools port on the guest's loopback (random per run) and
  reads every open page 8 s after start, then every 20 s (8 rounds) and once
  before it closes the browser: URL, title, the rendered HTML (4 MB), counts,
  forms, script and link URLs, `document.cookie`. It evaluates in an isolated
  world, so a page that replaced its own built-ins neither sees nor steers it.
  Files: `Logs\browser\dom\NNN-<target>.json`. Firefox runs have none.
- **Technologies.** `webtech.py` (ours) matches HTTP Archive's Wappalyzer
  technology definitions (github.com/HTTPArchive/wappalyzer, **GPL-3.0**)
  against headers, cookies, HTML, meta tags, script URLs and the URL. The
  definitions are data, never vendored here: `sandbox/install-webtech.sh`
  fetches one pinned commit (tarball SHA-256 checked) into
  `/var/lib/honeypot-windows-sandbox/webtech/<commit>` with its LICENSE and a
  `source.json`, and moves `current`. `js` and `dom` fingerprints are not
  evaluated. Bump: new COMMIT + SHA256 in the script, re-run.
- **Countries.** `geo_mmdb.py` reads the host's GeoLite2-Country database
  (stdlib MaxMind DB reader); lookups stay on the host. The live feed adds
  `cc` to connections when the bridge can read the database.
- **Domain registration.** Not captured: the backend's
  `GET /api/v1/intel/rdap?domain=` looks the registrable domain up on demand
  (IANA bootstrap, 24 h cache, 1 h for failures, one request a second and 30 a
  minute across callers, 429 beyond; only the name is sent). TLDs without
  RDAP (some ccTLDs) answer `available: false` with the reason.

None of these files is named `*.json`: the results importer takes every
`*.json` in the export directory for a run result (and skips these names
explicitly, `es_importer::is_run_side_file`).

The backend serves all of it through
`GET /api/v1/workbench/runs/{id}/artifacts/{analyzer_id}/{kind}` with kinds
`feed`, `webpages`, `bodies` (Range honoured), `stream-<conn>` and `shot-NN`,
under the same rules as the PCAP (owner or admin; viewers 403).

Install: `sandbox/install-run-targets.sh` (webpage.py, webpage_mitm.py,
webtech.py), `sandbox/live/install-live.sh` (geo_mmdb.py, live_feed.py),
`sandbox/install-webtech.sh` (the fingerprints).
