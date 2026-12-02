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
