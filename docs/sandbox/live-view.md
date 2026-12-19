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
| Connections, DNS, plaintext HTTP, TLS server names, streams | guest tap capture `guest.pcap` (full frames) | bridge capture `network.pcap` | CAPE's own capture `storage/analyses/<task>/dump.pcap` (its tcpdump writes with `-U`, #4370) |
| Decrypted HTTPS | mitm mode / TLS interception (`netgw/mitm/flows.jsonl`) | same | not live |
| Processes, files | Sysmon over the guest's one-way serial line (`telemetry.jsonl`, #4370, below); after the run without the port | guest monitor on the serial console (`guest-monitor.py`) | capemon's per-process logs `logs/<pid>.bson` and `files.json` (#4370, below) |
| Registry, connections and DNS with their process, other Sysmon events | same serial line (#4370) | no | capemon's logs: registry writes, connects, DNS lookups, remote-process writes and threads, services, mutexes, DLL loads |
| Suricata alerts (every EVE field per alert) | Suricata reading `guest.pcap` as it grows (`ids/eve.json`, #4369, below) | same, over `network.pcap` | same, over CAPE's `dump.pcap` (the `follow` pass runs beside the task, #4370) |
| CPU, memory | `virsh domstats` | same | same |
| Actions | `actions.jsonl` (live_control.py) | same | same (with a fixed end) |

**Suricata (#4369).** `sandbox/ids/sbx_ids.py follow` streams the run's own
capture file into `suricata -r /dev/stdin` in a container with no network
(loopback only), no capabilities, a read-only root and uid 65534; it never opens
an interface, so nothing can reach the tap, the bridge, the host or the internet
from it and no rule action can emit a packet. It starts before the guest boots
(one process spawn; Suricata loads its ~65k rules in about 35 s while the guest
boots, and since it reads the file, packets from before it was ready are not
lost). Each alert's whole EVE record goes to the Threats tab (records over 96 KiB
lose their packet and body fields, named in `_dropped`). When the run ends the
runner stops the capture first, then the follower, which sends the rest of the
file and waits for Suricata, so the same `eve.json` is the complete pass the
report shows (`ids` in the result); a failed live pass is redone offline.

Bounds: per-connection stream buffers (512 KiB in the feed, 4 MiB in the
stream viewer), 4000 connections, 200,000 events per session, 256 KiB per line,
files read incrementally. The bridge sends with blocking writes, so a slow
reader slows the file reading; nothing queues without limit. The dashboard's
relay (`/api/live-feed/...`) pauses the socket above 1 MiB buffered.

**CAPE behaviour (#4370).** `sandbox/live/cape_monitor.py` follows the running
task's `logs/<pid>.bson` (capemon sends every hooked call to CAPE's result
server, which appends the raw BSON stream; CAPE itself reads it only after the
analysis) with its own bounded BSON reader: 1 MiB per message (larger ones are
skipped unread), a length outside 5 bytes..32 MiB gives the file up with a note,
four levels of nesting, only the BSON types capemon writes, 4 MiB read per poll,
512 processes, symlinks never followed. The calls that matter become the same
events the Windows telemetry produces (`source: "cape"`, every argument in the
raw view). capemon stamps calls in the guest's clock; the offset to this host's
is measured from each file's last write. `files.json` adds every file CAPE
uploads with its SHA-256, at the uploaded copy's mtime in the task's `files/`
directory (#4429; the lines carry no time). The worker starts the live unit after submitting the
task (`live_session.py --feeds-json ... --control-mode ...`).

When the task ends, the live unit records the run's replay (#4429), as the
Windows and Linux runners do. It writes `<job>.feed.jsonl` (`live_feed.record_feed`
over the same sources plus the domain's CPU/RAM sampled every 2 s while the
task ran) and `<job>.stream-<conn>.jsonl` (`dump_streams` over `dump.pcap`)
into the CAPE results directory, beside the recording. Its facts go into
`<job>.replay.meta`. The worker grants the backend read access to the files
and moves the facts into the result as `replay`. Serving them is the
backend's `live_view::artifact_candidates`, which needs a `cape` root
(the results directory) and the CAPE child's job.

### Control modes (run option `control_mode`)

- `automatic` (default): the automation drives; nothing is controllable.
- `manual`: the analyst drives from the start; after `idle_fallback_seconds`
  (default 120) without analyst input the guest's automation takes over.
- `hybrid`: the automation drives; the analyst takes control and hands it back.

Manual and hybrid need live video and analyst control. Their session ends on
this host: the guest observes up to its cap (duration + `extend_max_seconds`
+ boot allowance) and stops when told. **Add time** extends the session up to
the cap; **Stop** ends it now; collection runs as usual.

CAPE (#4370) has manual and hybrid too, with a fixed end: its scheduler runs
the analysis for the task timeout, so Add time and Stop are refused (by the
backend and by `live_control.py --fixed-end`) and nothing is sent at the end.
Who drives is handed over with the same F13/F14: APIARY's module in CAPE's
analyzer (`sandbox/cape/capev2-overrides/analyzer/windows/modules/auxiliary/apiary_hostkeys.py`,
enabled by `conf/auxiliary.conf.d/60-apiary-hostkeys.conf`, uploaded into the
guest with every analysis) installs a low-level keyboard hook only when the
task options carry `apiary_control=manual|hybrid`, ignores injected keys, and
makes each of CAPE's human-module actions wait while the analyst has control
(manual starts paused). CAPE's human module stays CAPE's own; APIARY's
automation profiles do not apply on CAPE and the run records that.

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
actions are then embedded in the run options (never a reference). A profile
may reboot the guest once, `timing.reboot_after_seconds` (10 to 600, default
60) after the sample started, while the automation drives (#4370). The Windows
guest resumes (below); the Linux guest skips it and logs "reboot skipped" (it
ends its job on a reboot by design, #4047); CAPE ignores it.

The Windows guest runs the profile in its orchestrator; the Linux guest's
automated user is the interaction module (`guest-interact.py`); CAPE keeps its
human module. Every automation step lands in `interaction.log` and every
control change in `actions.jsonl`; both go into the run result's `actions`
(Windows, Linux and CAPE) and the run report's Actions page shows every entry
with all its fields, who drove, the profile, and the Linux simulated user's
record (#4370).

### Windows live telemetry (#4370)

The Windows guest reports its Sysmon log while the run goes, over a one-way
serial line. Design (Xore lifted the #490 "no guest channel" rule on
2026-12-04 and asked for the best fit):

- **Not WinRM**: a network path between guest and host, credentials stored in
  the guest (a sample with SYSTEM reads them), visible to the sample, and a
  host listener to attack.
- **Not virtio-serial**: the Windows domain has no virtio device on purpose
  (decoy realism): a Red Hat PCI device (vendor 1AF4) and its driver are a VM
  tell, and the images carry no virtio drivers.
- **A 16550 COM port** (`render-domain.py`: `<serial type='unix'>`, isa-serial,
  ACPI PNP0501, the inbox `serial.sys`): ordinary PC hardware, no driver to
  install, the same kind of line the Linux monitor uses. QEMU binds its output
  to `/var/lib/libvirt/qemu/apiary-telemetry-<domain>.sock` on the host. It is
  not a network device and has no address; the network modes, the egress guard
  and the kill switch are unchanged. The host never writes to it.

Guest side: `windows/orchestrate/guest-telemetry.cs`, staged with the job (like
the version 3 orchestrator) and compiled once per run with the .NET Framework
compiler every image has, as `C:\ProgramData\Microsoft\DeviceSync\devsyncsvc.exe`.
The orchestrator starts it at every logon, after clearing the Sysmon log on the
first boot. It reads the log by record id and writes each event (event id,
record id, time, every EventData field) as raw-deflated JSON in a checksummed
frame; it skips its own process's events (counted) and keeps the last record
sent, so after a reboot it continues where it stopped (the log survives the
reboot; boot-time events before logon arrive at logon). A port that cannot
keep up makes it lag (a tick every 2 s says how far), never drop.

Host side: `live/guest_telemetry.py pump`, started by `run_sample.py` for the
run's length when the domain has the port. Every byte is untrusted: frame,
checksum and inflated size checked, 160 KiB per line, 96 KiB inflated,
1500 lines (frames) and 4 MiB per second, 512 MiB per run; whatever is over a bound is
dropped and counted by reason (`noise`, `too_long`, `bad_frame`, `bad_crc`,
`bad_json`, `unknown`, `rate`, `cap`), and only known fields are kept, each
capped. It writes `telemetry.jsonl` (feed key `telemetry`): `proc`,
`proc_exit`, `file`, `reg`, `gnet`, `gdns`, `gsys` (other Sysmon events),
`boot` (one per collector start), `telemetry` (the guest's lag) and
`telemetry_host` (the parser's counters). Each guest event keeps its Sysmon
record id, its host arrival time (`ht`) and every EventData field (`data`, the
raw view). The orchestrator, the collector and the tools it runs are marked
`tooling`.

The end-of-run Sysmon export stays the authoritative record. `extra.json`
`telemetry.crosscheck` compares the two by record id: events missed live (by
kind, and how many came after the last live one), events seen live but not in
the export (an injected frame shows up here), arrival latency (p50/p95/max),
events per boot, the parser's drops. The recorded replay takes the live events
and adds only what the channel missed (source `sysmon`).

**Full-capture Sysmon (#4370, decided 2026-12-05).** The golden images keep
the SwiftOnSecurity configuration they were built with (pinned in
`packer/scripts/04-tools.ps1`); it skips most network connections (Edge,
svchost) and ordinary file and registry writes, so a sample's own changes could
be invisible live and in the export alike. Each run now applies
`windows/orchestrate/sysmon-full.xml` instead, without rebuilding an image:
`run_sample.py` stages it into `C:\Analysis` with the job (`job.sysmon`: path,
SHA-256, log size, export cap), and the orchestrator, before it clears the log
and starts the sample, checks its hash and runs the image's own
`Sysmon64.exe -accepteula -c` (output and the active rules in
`sysmon-config-apply.txt` / `sysmon-config-active.txt`), then sets the Sysmon
log's maximum size (`SYSMON_LOG_MAX_BYTES`, 1 GiB) so a run never wraps it.
Only this boot's running configuration changes; the disk is the run's overlay.
The configuration logs every process start and end, network connection, file
creation, stream and deletion (FileDeleteDetected, no archive copies), registry
key and value change, DNS query, pipe, WMI subscription, driver, remote thread,
raw disk read, process tampering and executable written to disk; process access
only to lsass.exe and full-access opens; no image loads, no clipboard, never a
block. `DnsLookup` and `CheckRevocation` are off (no lookups of the sandbox's
own on the guest network). Nothing is excluded in Sysmon: the sandbox's own
tooling and Windows' background are tagged (origins, below), never dropped.
`WINDOWS_SANDBOX_SYSMON_FULL=0` keeps the image's configuration.

The end-of-run export (`sysmon-events.jsonl`) is now written by the compiled
collector (`devsyncsvc.exe --export`, the whole log, up to 2,000,000 events),
not by `Get-WinEvent | ConvertTo-Json` capped at 20,000; the host copies the
Sysmon log and its export with their own cap (1 GiB each). The collector paces
the live channel at 1000 frames a second, below the host parser's 1500 lines a
second, so a burst (a full-capture run logs every registry write) makes it lag
behind the log rather than the host drop frames. `extra.json`
`telemetry.volume` records the event count by event id and the file sizes.

**Origins (#4400).** `guest_telemetry.Scope` gives every event, live and in the
export, an `origin`:

- `sample`: the detonated sample's process tree, followed by Sysmon's
  ProcessGuid (a reused pid never inherits another process's origin): the
  process named like the sample and everything it starts, and any process that
  runs a file the tree wrote (a Run key's command at the next boot, a task). For
  a URL run the launcher (`open-link.ps1`) is tooling and the browser it starts
  (or, in download mode, the file it saved) is the sample.
- `tooling`: the orchestrator, the collector, the launcher, their helpers
  (Add-Type's compiler, conhost, taskkill), the before/after snapshots and the
  Sysmon/wevtutil export, and the launcher's browser net log.
- `baseline`: a process the guest image starts on its own, from the per-image
  baseline `windows/orchestrate/baseline/<image>.json` (`make_baseline.py`,
  measured from benign full-capture runs: normalized image and command line).
- `system`: everything else.

Behaviour tags and key findings count only `sample`: in the live workspace
(`behaviourTags`, the dashboard), and in `extra.json` `behaviour` (techniques and
tags from the sample's process creation, registry and file events), which the
exported result adds to its techniques. Every capped list in `extra.json` puts
the sample's entries first. The sandbox's own PowerShell (`C:\Analysis`, a URL
run's launcher) is no longer read for download URLs or cradles. The Processes
tab's "Only important" hides `tooling` and `baseline` and keeps the sample's
tree; every process stays listed with it off (#4373).

A sample can open COM1 too if it first kills the collector (which holds the
port open), and write frames: they pass the checks like any guest data and are
shown as guest-reported, never trusted; the cross-check lists them.

**Reboot.** With `actions.reboot`, the orchestrator restarts the guest once
(snapshot `boot1`, `resume.json`, `Restart-Computer`); the action is in the
report's Actions. At the next logon it finds `resume.json` (taken once),
starts the collector again, takes snapshot `boot2`, restarts the automation
and the control keys, observes to the same deadline and collects as usual.
The sample is not started again. The runner gives the observation 120 s more
for the reboot; the domain keeps running (`on_reboot` restart), so the serial
socket and the live view continue. `extra.json` `telemetry.boots` and
`orchestrator_boot_lines` show each boot.

Setup: re-render and re-define each Windows domain once
(`render-domain.py --persona ... --name <os>-sandbox > dom.xml && virsh define dom.xml`,
see golden-image-rebuild.md); a domain without the port runs as before and the
page says the processes come after the run. `WINDOWS_SANDBOX_TELEMETRY=0` in
the worker's environment switches the channel off.

## Recorded replay and web-page analysis (#4338 addendum 2)

When a run with live video ends, the Windows runner records what its live
feed showed, so the same workspace page replays it beside the screen
recording, time-synced to the video:

| File (export dir) | What | Bound |
|---|---|---|
| `<job>.feed.jsonl` | the run's feed (`live_feed.record_feed`): hello (`recorded: true`, first and last event), every event ordered by time, `end` | 48 MiB |
| `<job>.stream-<conn>.jsonl` | one TCP connection's bytes, message by message (the stream viewer's format, `live_feed.dump_streams`) | 300 connections, 1 MiB per direction, 64 MiB per run |
| `stats.jsonl` (run dir) | the guest's CPU and memory every 2 s while it ran (`live_feed.stats_logger`), replayed as the CPU/RAM series | one line per sample |

The Linux route records the same since APIARY#4568, for every guest kind
(Ubuntu desktop, console, Debian ARM, Android 14). `worker.sh` calls
`live/linux_replay.py` once the export is written; its facts go into the
export as `replay` (`recorded`, `events`, `streams`, `sources`). The feed
holds the run's own sources (the bridge PCAP, Suricata's EVE log, the
gateway's flows, the guest monitor's console lines when the run had live
video, the action log, the CPU/RAM samples) and what the export knows:

| Guest | Processes | Files | Other |
|---|---|---|---|
| Linux | the sample's strace tree, start and exit (`process_tree[].ended_at`), origin `sample` | every file the run changed, at its mtime | the payload start (`payload_started_at`, the guest runner's mark before strace starts) |
| Android | each process list (one every ~5 s, `android/ps-times.tsv`) diffed against the pre-install list: first and last seen; origin `sample` for the app's user, `tooling` for the runner's adb tools, else `system` | the app's own directories | the app's logcat lines and the system's lines that name it (`gsys`, `logcat -v year -v UTC`); install, launch and monkey steps (`actions.jsonl`); the launch as the payload start |

The Android screen is recorded at one frame a second (`recorder.py
--frame-cmd-json`, `adb exec-out screencap -p` in the emulator's namespace as
its user) into `screen.webm`, and the emulator's processes' CPU and memory
into `stats.jsonl` (`live_feed.py stats --pid`). The Linux guests' CPU and
memory come from libvirt (`live_feed.py stats --domain`) on every run.

The analyst's forwarded input on an interactive run (apiary-dashboard#612
item 23): the bridge appends each click (button, position) and the number of
key presses per second (never which keys) to
`/run/apiary-live/control/<route>.input.jsonl`; at the run's end the runner
moves that run's lines into `input.jsonl` and the replay shows them as
`input click` / `input keys` actions by the analyst.

For a run that kept no such file, the artifact route answers 404 with `{error, state}`:
`state` is `not_captured` (a Linux run's replay, or a run that kept none) or
`pending` (the run has not ended), and `error` is the sentence the live
view shows under "Load the recording" (apiary-dashboard#619).

A URL run also gets its dynamic web-page analysis:

| File | What |
|---|---|
| `<job>.webpages.jsonl` | pages (from the target's first navigation on), per page: verdict, detections with severity and evidence, statistics, the parsed URL, the upstream certificate chain and whether it verifies, DNS A/AAAA answers with country, DOM snapshots and diffs against the served HTML, technologies with confidence, screen frames; plus every intercepted request with all headers (HTTP/2 pseudo-headers included) and where its bodies are |
| `<job>.bodies.bin` | the decoded request and response bodies the requests point into (offset, length); 4 MiB per body, 64 MiB per run |
| `<job>.shot-NN.png` | each kept screen frame on its own (the screenshot timeline) |
| `<job>.dom-NNN-<target>.jpg` | the page as rendered when its DOM snapshot NNN was taken (Chromium only) |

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
  It also takes a snapshot whenever a page's URL changes (checked every 2 s,
  at most 8), and with every snapshot a JPEG screenshot of that page over
  DevTools (apiary-dashboard#612 item 26). Each snapshot records its trigger
  (`timer`, `navigation`, `close`).
  Files: `Logs\browser\dom\NNN-<target>.json` and `.jpg`. Firefox runs have none.
  In `webpages.jsonl` each page's `dom.snapshots[]` is
  `{seq, t, at, trigger, target, url, title, html, html_size, html_truncated, screenshot_file}`
  in time order (HTML 1 MiB a snapshot, 12 MiB a page; `dom.snapshot_count`
  counts them). `screenshot_file` is the launcher's screenshot, else the
  screen frame nearest in time (15 s) between the navigations around the
  snapshot, else null.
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
`feed`, `webpages`, `bodies` (Range honoured), `stream-<conn>`, `shot-NN` and
`dom-NNN-<target>` (Windows, `image/jpeg`),
under the same rules as the PCAP (owner or admin; viewers 403).

Install: `sandbox/install-run-targets.sh` (webpage.py, webpage_mitm.py,
webtech.py), `sandbox/live/install-live.sh` (geo_mmdb.py, live_feed.py),
`sandbox/install-webtech.sh` (the fingerprints).
