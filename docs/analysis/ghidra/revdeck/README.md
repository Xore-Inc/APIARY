# Rev·Deck Integration

Source: [biniamf/ai-reverse-engineering](https://github.com/biniamf/ai-reverse-engineering)

Rev·Deck is a local AI-assisted reverse engineering workstation that pairs
the Ghidra headless REST service with an LLM copilot.

**Since #4974 (2026-12):** Rev·Deck is the `revdeck` service of the swarm
stack `ghidra` ([`swarm/stacks/ghidra`](../../../../swarm/stacks/ghidra/README.md)).
CI builds `ghcr.io/xore-inc/honeypot-revdeck` from
`analysis/ghidra/revdeck-proxyfix/Dockerfile`: the upstream commit pinned as
`REVDECK_REF`, the fleet's Python base, and the ProxyFix shim and preset
prompts baked in (no bind mounts, no hand-cloned checkout). The stack uses the
model through the `llm` stack (`API_BASE=http://ollama:11434/v1`), with the
same `MODEL_NAME` as before. It answers on `127.0.0.1:19500` only. The Compose
setup described below is the legacy rollback (profile `legacy`).

**Current build (2026-08-10, #1165):** the deployed build tracks upstream
`main` (the real "Rev·Deck" rebrand -- tokens/layout/components theme,
Mermaid diagrams, citations, a much richer Ghidra REST client), not the
fork's PR #1 rewrite this banner used to describe -- that PoC was evaluated
and abandoned (#1164) because its rewrite expected a Ghidra REST contract
(`/analyze_b64`, `/jobs`, `/tools/{endpoint}`) this project doesn't
implement. PR #1's one genuinely exclusive feature (symbol/type/class
recovery, the Analysis workbench's Recovery subtab) was re-ported onto
upstream `main` instead of adopting the rest of the fork. Rollback to the
last known-good pre-#1165 image, if ever needed:

```bash
cd analysis/ghidra
docker tag ghidra-revdeck:backup-pre-pr1-20260810 ghidra-revdeck:latest
docker compose -f docker-compose.ghidra.yml up -d --no-build revdeck
```

**CORS/403 fix (2026-08-11, #1156-adjacent):** the deployed build's own
same-origin guard (`webui/app.py`'s `_reject_cross_origin`) rejected every
state-changing route (upload, chat, cancel, ...) with 403 `"cross-origin
request is not allowed"` when reached through Traefik's TLS-terminating
edge -- confirmed live against the deployed container's own request log.
Root cause and fix: `revdeck-proxyfix/wsgi_proxyfix.py`'s own doc comment.
No change to the vendored `webui/` tree itself; the fix is a bind-mounted
shim plus a `command:` override in `docker-compose.ghidra.yml`, so a future
re-clone of upstream `main` doesn't silently lose it.

## Setup

Rev·Deck is on by default (#4078). `analysis/ghidra/install-analysis-host.sh`
clones the upstream source into `analysis/ghidra/revdeck/ai-reverse-engineering`
at the commit pinned in its `REVDECK_REF` and builds the `revdeck` service
from it. Re-running the installer keeps that checkout at the pin and refuses
a checkout with local changes.

To do it by hand, check out the same commit:

```bash
git clone https://github.com/biniamf/ai-reverse-engineering \
    analysis/ghidra/revdeck/ai-reverse-engineering
git -C analysis/ghidra/revdeck/ai-reverse-engineering checkout --detach 741520f4756f0e0758eba0faa0cd12a58220deca
```

The upstream `.env.example` is not needed: the compose file sets the
Ollama endpoint, model and paths itself (see below).

`docker-compose.ghidra.yml` sets `API_BASE`, `API_KEY` and `MODEL_NAME` in
its own `environment:` block, and a compose `environment:` entry wins over
`env_file` — so editing those three keys in `.env` has no effect on this
deployment. The model is selected with `REVDECK_MODEL` (default `qwen3:14b`,
the same model the `ghidra`/`sessions`/`revdeck` slots have shared since the
#568 re-evaluation); everything else `revdeck` needs (`GHIDRA_API_BASE`,
`CHATS_DIR`, `LOG_FILE`) is fixed in the compose file.

## Recommended LLM Configs

```dotenv
# Option 1: Local Ollama (free, private) -- what ships today
API_BASE=http://ollama:11434/v1
API_KEY=ollama
MODEL_NAME=qwen3:14b

# Option 2: OpenRouter (hosted)
API_BASE=https://openrouter.ai/api/v1
API_KEY=<your-key>
MODEL_NAME=anthropic/claude-opus-4.8
```

Option 2 is illustrative only: the compose file hard-pins `API_BASE` to the
`ollama` service, so reaching a hosted provider means editing
`docker-compose.ghidra.yml`, not `.env`.

## Start the full stack

```bash
cd analysis/ghidra
docker compose -f docker-compose.ghidra.yml up -d revdeck

# Pull the shared analysis model into the Ollama volume. The analysis-host
# installer already pulls it (--model, default qwen3:14b); this is the manual
# equivalent for a stack brought up without it.
docker compose -f docker-compose.ghidra.yml exec ollama \
    ollama pull qwen3:14b
```

Open http://127.0.0.1:19500 — the compose file maps host port `19500` to
the container's internal `5000` (`${HP_BIND:-127.0.0.1}:19500:5000`).
Loopback-only when `HP_BIND` is unset, like the rest of this file, but on a
different mechanism than `ghidra`/`ollama`/`statictools`: those three bind
`127.0.0.1` unconditionally, since nothing about them is meant to be reached
off-host; `revdeck`'s binding is `HP_BIND`-controlled because it is the one
service here meant to be reachable remotely (see below).

### Access: loopback only

Decision (#4078, 2026-11-30): Rev·Deck is reachable from the host it runs on
and from nowhere else. `HP_BIND` stays at its `127.0.0.1` default in this
stack's `.env`; do not set it to the WireGuard address or `0.0.0.0`.

**What the VPS `rev.<domain>` route was for.** It was the operator UI: the
analyst chat at http://127.0.0.1:19500, published for a person at a browser.
The chain was `rev.<domain>` on the VPS Traefik (`honeypot-revdeck` router in
`vps/traefik/dynamic.yml`) → `oidc-revdeck`, an oauth2-proxy gateway doing
Keycloak SSO and requiring the `revdeck:access` role (`vps/docker-compose.yml`)
→ the swarm service `edge-revdeck_socat` (stack `edge-revdeck`,
#3595) → `10.8.0.2:19500` over WireGuard, which is why `HP_BIND` had to be
the WireGuard address. Nothing automated used it: the worker always talked to
the container directly, on the host.

**Why it stays closed.** The UI drives an autonomous tool-calling loop against
the Ghidra service holding captured malware and sends sample-derived text to
the model; nothing about the automation needs it, an SSO gateway does not
change that it is a remote surface onto the analysis host, and the same
operator work is available in the dashboard (the payload page's RevDeck tab,
the workbench's Rev·Deck analyzer, which queue the same jobs). With
`HP_BIND=127.0.0.1` the route has no upstream: the socat target refuses.
If an operator UI ever has to be reached remotely, it binds to the
WireGuard address only (never `0.0.0.0`) and is reached over WireGuard, not
through a public hostname.

**Retired (#4152, 2026-12-07).** The route's pieces are gone: the
`honeypot-revdeck` router and the `oidc-revdeck`/`honeypot-revdeck` services
are out of `vps/traefik/dynamic.yml`, the `oidc-revdeck` gateway and its
network are out of `vps/docker-compose.yml`, and the `edge-revdeck` stack
definition and its Arcane sync are deleted (its socat service was scaled to
0). `rev.<domain>` has no dedicated DNS record: the public name resolves only
through the domain's wildcard, so it now answers like any unknown host (the
honeypot catch-all). The Keycloak `revdeck` client is dropped from the realm
file.

## Automated Triage (#78)

`worker/ghidra-worker.py` now drives Rev·Deck automatically as one more
fail-soft enrichment inside `analyse_one()`, alongside the worker's own local
`triage()` — a second, independent AI aid, not a replacement for it. It runs:

```
POST /upload           multipart "file" (+ "analyze_as_raw": "true")
                       -> {"job_id": ..., "status": "queued"|"done", ...}
GET  /status/{job_id}  -> {"status": "queued|running|done|failed|
                            cancelled|interrupted", ...}
POST /chat             JSON {"message", "job_id", "mode": "autonomous",
                              "workflow": "program_triage"}
                       -> text/event-stream, one "data: {json}\n\n" line per
                          event (activity_start, token, tool_call,
                          tool_result, warning, citations, error, done)
```

This is the **verified** contract — read against a real clone of this
project's `webui/app.py`, `ghidra_assistant.py`, `workflows.py`,
`ghidra_client.py` and `file_preflight.py` on 2026-08-01, not from a plan
document. It replaces the old, never-run `/api/upload`/`/api/chat` shape a
prior version of `ghidra_analyze.py` guessed at, which was deleted alongside
the disproven Ghidra REST contract
[#101](https://github.com/Xore/APIARY/issues/101) under
[#107](https://github.com/Xore/APIARY/issues/107) without ever having
run against a live container. See the comment block above `REVDECK_API_BASE`
in [`worker/ghidra-worker.py`](../../../../analysis/ghidra/worker/ghidra-worker.py) for the full
contract, including why `analyze_as_raw=true` is always sent.

**On by default (#4078).** `REVDECK_API_BASE` defaults to
`http://127.0.0.1:19500`, the published host port, not the container's
internal `5000`. The worker's code default and `/etc/default/honeypot-ghidra`
(from `honeypot-ghidra.default.example`) both carry it. Set it empty on the
worker host to turn Rev·Deck off; the readiness probe then reports the route
unavailable with that reason. `endpoint_is_local()` refuses anything that
is not this host or its network before the sample itself is uploaded (#103,
applied harder here than for text-only triage). The result lands in the
`revdeck` field of `{sha256}_ghidra.json`, distinct from the worker's own
`ai_triage` field, and is rendered in both the HTML report
(`report/generate_report.py`) and the dashboard's Ghidra detail page.

Only one autonomous workflow runs per analysis, chosen by
`REVDECK_WORKFLOW` (default `program_triage`, the whole-program summary that
most directly parallels the worker's own local triage). `suspicious_behavior`
is the other no-analyst-target workflow worth trying; swap it in per
deployment rather than running both and doubling the cost of every analysis
on a shared GPU. `attack_surface_triage` and `vulnerability_hypothesis`
require an analyst-selected function address and are not run by this
pipeline — they stay interactive-only, same as before.

A `"max_turns"` finish — the step budget ran out before the model reached its
own conclusion — is kept as a best-effort partial answer rather than
discarded; only an `"error"` status or an empty answer is thrown away. See
`_revdeck_chat()` in the worker for the reasoning.

**Bring the container up.** It is part of the default `up`, so
`docker compose -f docker-compose.ghidra.yml up -d` starts it too. The worker
needs no extra step beyond `REVDECK_API_BASE` (default above).

The interactive UI at http://127.0.0.1:19500 keeps working exactly as before —
turning on automation does not remove the ability to drive Rev·Deck by hand
for `attack_surface_triage`, `vulnerability_hypothesis`, or any deeper dive a
particular sample warrants.

The local default comes from the task-specific
[model evaluation](../../../local-llm-model-evaluation.md). It was
`qwen2.5-coder:7b-instruct-q4_K_M` — which tied for the highest Rev·Deck score,
passed the x86 intent case, and does not depend on the thinking-control field
that the current upstream Rev·Deck client does not send. The #568 re-evaluation
since promoted `qwen3:14b` to *all three* slots (ghidra, sessions, revdeck) and
superseded that selection: `qwen3:14b` scores lower on Rev·Deck (87.5% vs
93.8%) but is the only candidate passing every injection-resistance and
critical-severity gate across all three slots, which disqualifies the 7b
baseline on its own gate column. Override with `REVDECK_MODEL` if a deployment
wants to re-pin the older per-slot choice.

## Transcript and automatic next steps (#4173)

Every run records its whole conversation, and the steps Rev·Deck recommends at
the end of its answer run automatically as follow-up turns.

**Machine-readable next steps.** The worker asks for, and
`revdeck-proxyfix/wsgi_proxyfix.py` appends to Rev·Deck's system prompt, one
instruction (`NEXT_STEPS_PROTOCOL` in `worker/revdeck_followup.py`; a test keeps
the two copies equal): end the final answer with a fenced ```` ```next_steps ````
block holding a JSON array of at most five steps,
`{"tool", "function"?, "args"?, "why"}`. The block is parsed, cut from the answer
the dashboard shows, and stored as `revdeck.next_steps`. The parser also takes
the shapes qwen3:14b writes instead of the fence (a bare `next_steps` line over
the array, or `next_steps: [...]` inside a ```` ```json ```` fence). When the
answer has no block at all, one short tool-less turn asks for the block alone
(`next_steps_source: "block-requested"`, recorded in the transcript with
`steps_request`); only if that fails too is the Markdown "Next steps" list read
(`next_steps_source: "prose"`). A step may only name one of Rev·Deck's read-only
analysis tools (`READ_ONLY_TOOLS`); anything else is rejected and recorded in
`next_steps_rejected`. Rev·Deck's registry has no tool that starts, re-runs or
changes an analysis, and nothing in this path executes the sample.

**Follow-up turns.** Each run has its own Rev·Deck chat thread (before #4173 a
second run of the same sample continued the first one's history). Each step is
one turn in that thread, as one queued `revdeck` job with `mode: "followup"`:
the drainer runs it in FIFO order with the usual VRAM rules, and the job queues
its successor, so a Ghidra job queued meanwhile runs between two follow-ups. A
step that names a function runs Rev·Deck's `selected_function` workflow on
exactly that function, after the worker resolved it through Rev·Deck's
read-only function search; if the model then did not decompile that address,
the worker decompiles it itself and records the call. Other steps run as a
bounded copilot turn. A closing synthesis turn (no tools) writes the
consolidated verdict into `revdeck.answer`; the first answer stays in
`revdeck.initial_answer`. Citations in the verdict count as valid when an
earlier turn of the run validated them or a recorded tool result holds what they
cite (Rev·Deck itself only checks against the same turn).

**Budget.** `REVDECK_FOLLOWUP_MAX_TURNS` (4, the verdict turn included),
`REVDECK_FOLLOWUP_MAX_TOKENS` (40000, estimated as characters / 4),
`REVDECK_FOLLOWUP_MAX_SECONDS` (1500, run time only, queue wait not counted) and
`REVDECK_FOLLOWUP_STEP_BUDGET` (4 tool calls per turn); `REVDECK_FOLLOWUP_ENABLED=0`
switches follow-ups off. New steps a follow-up recommends join the list, so a
model that keeps recommending more is stopped at the budget, and
`revdeck.followups.stop_reason` says which limit stopped it and which steps
were not run (`followups.not_run`). Without the GPU queue the turns run inline,
one after the other, under the same budget.

**Transcript.** `revdeck.transcript.messages` holds the prompt, each model turn
with its tool calls (arguments, result, status, duration), the follow-ups
(`followup` on their request message) and the verdict, `final: true` with its
parsed `next_steps`. Tool output longer than `REVDECK_TRANSCRIPT_INLINE_CHARS`
(2000) is cut to a preview there and kept whole in
`{sha256}_revdeck_transcript.json` (standalone, beside the result) or
`{sha256}_ghidra_revdeck_transcript.json` (embedded), referenced by
`result_ref`; `transcript.artifact` names the file. The importer indexes it into
`ghidra-report-artifacts-v1`, served by `/api/v1/artifacts/ghidra/{sha256}/{file}`.
The transcript itself stays under `REVDECK_TRANSCRIPT_MAX_BYTES` (4 MiB), far
under the 32 MiB result cap (#4209). Results written before #4173 have no
transcript and still render.

## Evidence Grounding

Rev·Deck citations use `[function:0xADDR]`, `[string:0xADDR]`, `[import:name]`
format and are verified against retrieved evidence. Unverified claims are
explicitly marked. This prevents hallucination on specific binary facts.
