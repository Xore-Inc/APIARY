# Embedded payloads and Rev·Deck profiles (#4338 part C)

Ghidra and Rev·Deck analyse the file they are given. A dropper that carries its
real payload in a resource, an overlay or an appended archive was therefore
judged by its loader stub alone: the WannaCry launcher
`ca076102fad87da50fd422d479fd2c8f0ed5ec8466b6d4282a36c99b236b7354` came out as
"a small game executable" (`PlayGame` export), because the worm, its kill
switch, the SMB exploit and the ransomware all sit in nested images inside it
(`docs/llm-benchmark.md` section 12).

## Embedded payloads

After Ghidra has analysed a sample, `ghidra-worker.py` asks the statictools
sidecar (`POST /v1/embedded`, `analysis/ghidra/statictools/embedded.py`) for the
payloads inside it. They are found by structure, never by running anything:

| Kind | How it is found | What happens to it |
|---|---|---|
| PE image | an `MZ` header whose `e_lfanew` points at `PE\0\0`; ends with the last section's raw data | stored, analysed (Ghidra, triage, YARA), may contain further payloads |
| ELF image | ELF header; ends with its section/program header tables and segments | same as PE |
| ZIP archive | end-of-central-directory record, or a run of local file headers when the archive has none (WannaCry's) | stored and **listed** (names, sizes, encrypted flag); never decompressed or decrypted |

Only top-level payloads are reported per file; the worker recurses into each
PE/ELF child itself, up to `GHIDRA_EMBEDDED_MAX_DEPTH` (default 5) levels and
`GHIDRA_EMBEDDED_MAX_NODES` (default 8) analysed children per sample. The
sidecar caps a response at 16 children, 48 MiB per child and 96 MiB in total.
lief labels each child with the PE resource or overlay it came from.

Each child is written to `GHIDRA_EMBEDDED_DIR` (default
`/var/lib/honeypot-ghidra/embedded`, root 0700 with the same read grant as the
results spool) under its SHA-256, which the worker verifies against the bytes,
with a `<sha>.json` sidecar naming every parent (SHA-256, offset, origin,
depth). Nothing there is executed on the host. Every analysed child gets its own
`{sha}_ghidra.json` result, which carries `embedded_from`; the parent's result
carries `embedded`, a digest of its children (and theirs): triage risk and
family, YARA matches, imports of interest, indicator strings and archive
member names. Children get Ghidra and triage but no Rev·Deck run of their own.

Every sample and child is also matched against the active upstream YARA
release (#4339, `GHIDRA_YARA_RULES`, default
`/var/lib/apiary/rules/yara/current/rules.yarc`, run by the host's `yara`):
result field `yara`.

WannaCry's launcher unpacks to: two wrapper images, the worm (kill-switch
domain, `\\%s\IPC$`, the service `mssecsvc2.0`), `tasksche.exe` (the
ransomware: `CryptGenKey`, `WNcry@2ol7`, `icacls`) and its resource archive
(`b.wnry`, `c.wnry`, `r.wnry`, `msg/m_*.wnry`, ...).

Ordering: a sample's result is written as soon as its own analysis is done;
its embedded payloads are analysed after that and their digest is patched into
the result (`embedded`), so a triage job queued for the sample (or a child)
always finds the file it patches. For a captured sample this happens before its
queued Rev·Deck run, which reads the digest.

## Rev·Deck profiles

The first Rev·Deck turn starts with a profile block: what to inspect first,
the tool order, the indicators the verdict must confirm or rule out, and the
embedded payload digest, fenced as untrusted data the model may cite but not
follow. The model is told to judge the sample as delivered: an indicator found
in an embedded payload counts as present in the sample, cited by the payload's
SHA-256 prefix (the first live WannaCry run called the launcher "not the main
payload" and marked the worm's indicators "not in this file"). Profiles (`analysis/ghidra/worker/revdeck_profiles.py`):

| Profile | Selected by | Step budget |
|---|---|---|
| `ransomware_worm` | ransomware/worm YARA hits, `.wnry`/ransom/bitcoin strings, `IPC$`/SMB, shadow-copy deletion, Crypt* imports, archive members | 24 |
| `iot_botnet_elf` | ELF plus Mirai/Gafgyt/Mozi YARA hits or watchdog/busybox/telnet strings | 16 |
| `rat` | RAT YARA hits, keylogging/screenshot strings, socket and hook imports | 16 |
| `miner` | miner YARA hits, stratum/xmrig/pool strings | 12 |
| `document_macro` | OLE/OOXML documents with auto-run macro strings | 12 |
| `dropper_loader` | resource/download/process-start imports, embedded payloads | 16 |
| `generic` | nothing above scores 4 or more | 16 |

Signals come from the sample and from every embedded payload, so the WannaCry
launcher (on its own only a `dropper_loader`) is profiled `ransomware_worm`.
The choice and its reasons are stored in the result as `revdeck.profile`.

**Manual choice:** a `{sha}_revdeck_profile.json` next to the result
(`{"profile": "rat"}`) overrides the automatic choice for that sample;
`REVDECK_PROFILE` in `/etc/default/honeypot-ghidra` forces one for the host.

## Interactive Rev·Deck

An administrator steers a run's follow-ups from the dashboard:
`POST /api/v1/revdeck/{sha}/actions` (backend `revdeck_actions.rs`) with
`{"action": ..., "target": "embedded"|"standalone", ...}`:

| Action | Effect |
|---|---|
| `ask` (`text`, at most 2,000 characters) | a question turn, first in line, answered by the model from evidence it retrieves |
| `approve` / `skip` (`step_key`) | run, or drop, one recommended next step |
| `continue` | switch to automatic mode and run what is pending |
| `finish` | write the consolidated verdict now |
| `stop` | end the run; pending steps are kept as not run |
| `mode` (`auto`, `manual`, `hybrid`) | auto runs every recommended step, manual waits for the analyst to approve each one (status `awaiting`), hybrid runs automatically but takes questions and approvals |
| `budget` (`turns`, `seconds`, `tokens_estimated`, `step_budget`) | raise or lower the follow-up budget within the worker's caps (12 turns, 3,600 s, 120,000 tokens, 12 steps) |

The backend validates the action and writes a `{sha}.revdeck-action-<id>`
marker into the Ghidra request spool; it never talks to Rev·Deck. The worker
re-validates it, appends it to the run's inbox (`{sha}_revdeck_actions.jsonl`
beside the result) and queues the turn on the GPU queue. The inbox is applied
by whoever owns the result document at the time (the follow-up turn at its
start, or the scheduler when nothing is queued or running), so an action never
races a turn's own write. Every applied action is logged in
`revdeck.followups.analyst_actions`. The default mode is
`REVDECK_FOLLOWUP_MODE` (auto) or a per-sample `{sha}_revdeck_mode.json`.

## Benchmark

The Rev·Deck suite (`analysis/llm-bench`, version `revdeck-v3`) sends every
case the same profile block, built from the sample's result by the worker's own
module, and keeps the WannaCry launcher as a fixed regression case: it passes
only when the verdict says ransomware or worm and states the kill switch,
SMB/MS17-010 propagation, the encryption routine and the ransom note.

## Limits

- Encrypted archive members and payloads decrypted only at run time (WannaCry's
  `t.wnry`) stay opaque to static analysis; their names still reach the digest.
- In the non-queue fallback (`GPU_QUEUE_ENABLED=false`) Rev·Deck runs before
  the result is written and gets the generic profile.
