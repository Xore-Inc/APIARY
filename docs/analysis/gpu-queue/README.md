# Shared GPU job queue

One RTX 4000 Ada Generation (20475 MiB) is shared across every GPU-bound
consumer in this stack (`docs/gpu-ml-worker-acceleration.md` §5,
`docs/local-llm-model-evaluation.md`'s #568 section). Until now, a consumer
that needed the card while it was busy either blocked, competed with
whatever else was running, or (Ghidra's automated triage, the first
consumer wired up) simply skipped that request. This directory holds the
shared mechanism: check free VRAM before calling Ollama, and if there isn't
enough, defer the job instead of losing or blocking it.

## Why Elasticsearch, not a file or a database

Queue state lives in Elasticsearch (`gpu-job-queue` index), the same rule
the dashboard's read path already follows for everything else it shows an
operator — no direct file access. That also means any consumer, in any
container or on the bare host, can enqueue and any other process (the
dashboard, a drainer, an operator running `curl`) can see and act on the
same state without needing a shared filesystem.

## `gpu_queue.py`

Deliberately stdlib-only (`urllib` + `subprocess`, no `elasticsearch`
client, no third-party dependency) so this exact file can be vendored
as-is into any worker's environment, containerized or not. It is
*vendored*, not imported across process/container boundaries:

- `analysis/ghidra/worker/gpu_queue.py` — installed alongside
  `ghidra-worker.py` by `install-analysis-host.sh`.
- `llm-worker/gpu_queue.py` — copied into the container image at build
  time (llm-worker doesn't call into this yet; ghidra-worker.py's AI
  triage is the only consumer today, see "What's wired up" below).

Every consumer's test suite has a contract test asserting its vendored
copy matches this canonical one byte-for-byte (same pattern as
`ghidra-worker.py`'s `TRIAGE_SYSTEM`/`evaluate-models.py` contract test) —
a copy that's drifted is exactly the kind of thing easy to miss in review.
Keep them in sync by hand; there's no build step that does it for you.

### Host-side callers and Elasticsearch

Elasticsearch has no port published to the host on purpose — every other
consumer reaches it by Docker network alias (`http://elasticsearch:9200`),
never from outside Docker. `ghidra-worker.py` is a bare host-level systemd
service, not a container, and can't resolve that name directly.
`gpu_queue.py` detects this (`/.dockerenv`'s absence, the standard way to
tell) and bridges host-side calls through a throwaway
`docker run --network honeynet curlimages/curl` container instead — the
same pattern this repo's other host-side scripts already use for
Elasticsearch access. Containerized callers use `urllib` directly.

## What's wired up

**Ghidra automated triage** (`analysis/ghidra/worker/ghidra-worker.py`):
before calling Ollama for AI triage, checks `gpu_queue.has_headroom()`
against `GHIDRA_TRIAGE_ESTIMATED_VRAM_MIB` (default 14500, measured live
for the approved `qwen3:14b` at the ghidra slot's context — see
`docs/local-llm-model-evaluation.md`'s #568 section). If there isn't
enough, the job is enqueued (`job_type: "ghidra-triage"`, `payload.evidence`
holding exactly what would have been sent to the model) and the
deterministic analysis (decompilation, imports, strings, fuzzy hashes,
capa) still completes and is written normally — only the AI triage field
is deferred, not the whole result.

**The queue is a best-effort optimization layered on triage's pre-existing
fail-soft contract, never a new way for it to fail worse than before this
existed.** If the queue itself is unreachable when a job would be
deferred (Elasticsearch down, a network hiccup), `ghidra-worker.py` falls
through to calling Ollama directly instead of losing the analysis over an
infra problem unrelated to whether the model itself works.

**`gpu-queue-drain.py`**, triggered every 2 minutes by
`honeypot-gpu-queue-drain.timer`, picks up the oldest queued
`ghidra-triage` job, re-checks headroom and `abort_requested`, and if
there's room, imports `ghidra-worker.py` as a module to reuse its exact
`run_triage_workflows()` (so a deferred job's result looks identical to
what a live run would have produced) and `patch_result_triage()` (fills in
just the `ai_triage` field on the already-written result, atomically).
Processes at most one job per invocation — simple, and the next tick picks
up wherever this one left off.

**Rev·Deck jobs (#4078).** All of Rev·Deck's work is a queued `revdeck` job
(`job_type: "revdeck"`, `ref` the sample's SHA-256, `payload.mode`
`embedded` or `standalone`, `payload.requested_at`), and this drainer is the
single serialization point for the card. `ghidra-worker.py` no longer calls
Rev·Deck while holding the GPU: after a Ghidra result is written it enqueues
the embedded job, and a standalone spool request becomes a queued job with its
`.request.running` claim left in place. The drainer resolves the job's key
through the worker's `resolve_key()` (a SHA-256 or a Dionaea MD5, with the
Elasticsearch bytes mirror as a fallback when the file is gone, SHA-256
verified), runs `revdeck_triage()`, and then either patches the revdeck
fields of the sample's `{sha256}_ghidra.json` and re-renders its report
(`embedded`), or writes `{sha256}_revdeck.json` and settles the claim
(`standalone`). A request for the same sample and mode that is already
queued or running reuses that job. If the queue cannot take the job the work
runs inline, as it did before the queue.

**Triage yields.** Ghidra triage joins the queue, behind whatever is there,
whenever a job is running or waiting (not only when VRAM is short), instead of
calling the model directly while Rev·Deck holds or is about to take the card.
**Unload before refusing.** When a job needs more VRAM than is free, the
drainer unloads what Ollama has resident (`keep_alive: 0` for each model in
`/api/ps`; the model files are never touched), waits up to
`GPU_QUEUE_UNLOAD_WAIT` (90 s) for the card to show the room, and only then
starts the job. It unloads only when what is resident would actually free
enough; a card held by something that is not the shared Ollama leaves the job
queued, as before. `GHIDRA_REVDECK_ESTIMATED_VRAM_MIB` (default 14500) is a
`revdeck` job's claim. The unit's `ReadWritePaths` now include the Rev·Deck
spool and results and the sample store's parent (see
[the Ghidra docs](../ghidra/README.md#where-a-sample-is-analysed-from)).

**Run report summary and Sigma rules (#4146).** The run report's Results menu
queues `sandbox-report-summary` (a written summary with recommendations, by
`apiary/orcasaq-2-27b:64k`, estimate 18,600 MiB) and `sandbox-report-sigma`
(Sigma rules, by `apiary/agentic-27b-v2:iq4_xs`, 15,800 MiB) through
`POST /api/v1/run-reports/{kind}/{id}/llm/{summary|sigma}`
(`backend-service/src/run_report_llm.rs`; administrators only, viewers are
read-only). The job id is `<job_type>-<kind>-<id>`, the `ref` is the run's key
(a sandbox job id, or a CAPE SHA-256 for kind `cape`), and `payload.evidence`
is the run's document as the backend read it, with the guest's pre-run state,
the hypervisor log and the API-call trace left out and long lists cut, so the
drainer reads nothing else. A job already queued or running is reused; a
finished one is replaced (regenerate). The drainer runs
`analysis/ghidra/worker/report_llm.py` on the local Ollama (same
`endpoint_is_local()` rule, same lease yield and headroom/unload path as every
other job), cuts the evidence to each model's context, and writes the answer to
the queue document's `result`, which `GET /api/v1/run-reports/{kind}/{id}/llm`
returns to any signed-in reader. Sigma rules are checked before they are
offered: `sigma_lint.py` runs in the apiary-sigma image (pySigma 2.2, no
network, read-only) and makes the checks `sigma check` makes (parse with every
error collected, every installed validator, ATT&CK tags against the knowledge
sync's local MITRE release) plus a Lucene conversion; id, date, author and
status are set there, never taken from the model. A rule with a parse error, a
medium/high validator issue or a failed conversion is not offered (only its
title and the reasons are kept), and when nothing passes the model is asked
once more with the findings.

A sandbox run's rules are also gated on what they match (#4417). The drainer reads the
run's document and up to 30 other runs of the same platform (not a rerun of the same
sample, nothing the sandbox scored 50 or more) from `sandbox-analysis-v1` (the
`apiary_gpu_queue` role has read on it), maps their process tree, registry and file
changes and network summary to Sigma field names per log source
(`sigma_events.py`), and hands them to the linter. Before the checks, values that belong
to one guest (user SIDs, profile folders `C:\Users\<name>` and `/home/<name>`, the
computer and user names) are rewritten to the stable tail of the value under
`|endswith` or `|contains`; the offered rule records what changed (`generalised`). A rule
is offered only if it fires on its own run's events and on none of the baseline runs'
(`gate` on each rule has the counts; the result's `gate` says whether the check ran).
CAPE runs have no such events and are offered ungated, and so is a run whose document
cannot be read; the result says so in `gate.note`. The matcher is
`scripts/sigma_feeds.py`'s `rule_fires`, bind-mounted read-only into the linter
container. Staleness bounds: summary
`GPU_QUEUE_REPORT_SUMMARY_TIMEOUT` (900 s) + 600, Sigma twice
(`GPU_QUEUE_REPORT_SIGMA_TIMEOUT` 600 s + the linter's 120 s) + 600. Like
`vault-rag`, the call is not streamed, so an abort lands before the job starts
or not at all.

**Dashboard** (`arcane/home/honeypot-dashboard/backend-service/src/gpu_queue.rs`,
routes `/api/v1/gpu-queue`, `/api/v1/gpu-queue/page` and
`/api/v1/gpu-queue/{job_id}/abort`): the payload workbench's "GPU queue"
section reads `/page` (ES-only `search_index` against `gpu-job-queue`): 20
jobs a page, newest first, filtered by status, with the status counts over the
whole queue and every cell (job name, times in the operator's zone, run time,
VRAM, result link or note) formatted by the backend (apiary-dashboard#578). It
offers an Abort button on anything still `queued`. `/api/v1/gpu-queue` still
answers the whole queue raw, results included, for an administrator.
Abort only has an effect before a drainer has committed to running a job
— once `running`, the Ollama call is already in flight, matching
`is_abort_requested()`'s own contract. Setting the flag on a
running/finished job is harmless (the drainer only checks it before
starting a queued one), just a no-op.

## What isn't wired up yet

- **llm-worker** (session/payload/report analysis) doesn't check headroom
  or enqueue yet — `llm-worker/gpu_queue.py` is vendored and contract-tested,
  ready to wire in, but the actual integration (llm-worker's own equivalent
  of `_triage`'s headroom check) hasn't been done.
- **Rev·Deck's interactive chat** (the web UI on loopback, driven by hand) has
  no queueing: an interactive session waiting on a queue doesn't have an
  obvious UX. Its automated runs are queued, see above (#4078).
- **GitHub-analysis publishing** — not GPU-bound itself (it publishes
  already-computed Ghidra results), out of scope.
- **Concurrent-model-loading awareness**: the queue only checks free VRAM
  right now, not whether `OLLAMA_MAX_LOADED_MODELS` would actually let two
  jobs' models coexist. `analysis/ghidra/benchmarks/probe-gpu-capabilities.py
  --concurrent-load-models` exists to measure that manually; the queue
  doesn't consult it yet.

## ES document shape

```json
{
  "job_id": "uuid",
  "job_type": "ghidra-triage",
  "ref": "sha256 of the capture (or another job-type-specific reference)",
  "model": "qwen3:14b",
  "estimated_vram_mib": 14500,
  "status": "queued | running | completed | failed | aborted",
  "requested_at": "2026-08-05T15:35:08Z",
  "started_at": null,
  "finished_at": null,
  "abort_requested": false,
  "error": null,
  "attempts": 0,
  "payload": {}
}
```

`payload` is job-type-specific and not indexed as structured fields
(`"enabled": false` in the mapping) — nothing queries into it, a drainer
just fetches the whole document and reads what it needs to actually run
the job later.
