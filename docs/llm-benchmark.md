# Use-case LLM benchmark (#4245)

Phase 1 and 2 of epic #4245: what APIARY asks a local model to do, which
models are worth testing for each job, one benchmark suite per job built from
real captured data, and how each candidate fits the shared RTX 4000 Ada
(20 GB). Sections 1–8 are the first round (2026-12-01); **section 9 is the
widened round (2026-12-02) and supersedes their numbers and
recommendations.** Phase 3 (switching models) waits for Xore's decision.
**No production model has been changed.**

Code: [`analysis/llm-bench/`](../analysis/llm-bench/). Serving stack: the swarm
stack [`swarm/stacks/llm-bench`](../swarm/stacks/llm-bench/README.md) (since #3587,
scaled to 0 outside a run; `analysis/llm-bench/compose.yml` is its legacy rollback).
Tests: `python analysis/llm-bench/tests/test_llmbench.py` (CI runs it).

## 1. Inventory: every LLM call in APIARY

Measured 2026-12-01 from the code paths, the live Ollama log and the
`llm-analysis` index. "Live Ollama" is the `llm_ollama` swarm service
(`ollama/ollama:0.40.21` since 2026-12-04, section 15; `OLLAMA_CONTEXT_LENGTH=32768`, `OLLAMA_KV_CACHE_TYPE=q8_0`,
one loaded model, one slot, keep-alive 30 m).

| Use case | Caller | Model today | Request | Output contract | Context (measured) | Frequency | Latency budget |
|---|---|---|---|---|---|---|---|
| Session analysis | `llm-worker` (always on) | `qwen3:14b` Q4_K_M, digest `bdbd181c` | `/api/chat`, think off, temp 0, seed 66, `num_ctx` 8192, `num_predict` 512 | `SessionAnalysis` JSON schema as `format` (grammar) | prompt p50 1,045 / p99 1,054 / max 1,082 tokens, output p50 167 / max 287 | 7,300–9,900 per day (25,683 since 2026-11-28), **only 240 distinct transcripts** | p50 5.0 s, p99 5.7 s today; ~47 % GPU duty in daytime |
| Payload analysis | `llm-worker` | same | same | `PayloadAnalysis` schema | 508–693 tokens | rare (3 total) | same |
| Daily report | `llm-worker` (`LLM_DAILY_REPORT_ENABLED`) | same | same, 1/day | `DailyReport` schema (strings ≤ 1,200 chars, #1748) | 3,222–5,164 tokens, evidence truncated in 3 of 4 | 1 per day | 11–15 s |
| Ghidra triage | `ghidra-worker` (host), queued via `gpu-job-queue` when busy | `qwen3:14b` | OpenAI `/v1/chat/completions`, `reasoning_effort: none`, temp 0, seed 144, `max_tokens` 512 (host env), server context 32,768 | `response_format: json_object`; 2 workflows per sample (`program_triage`, `suspicious_behavior`) | evidence ≤ 200 strings / 150 imports / 100 functions | per Ghidra analysis (on demand) | `GHIDRA_TRIAGE_TIMEOUT` 300 s; 11.5 GB VRAM resident at ctx 32k |
| Rev·Deck | `ghidra-revdeck` service, driven by `ghidra-worker` jobs (`revdeck`, follow-ups `mode: followup`) | `qwen3:14b` (`MODEL_NAME`) | OpenAI chat with 16 read-only tools, server context 32,768 | prose verdict with `[function:0x…]` citations + a `next_steps` JSON block (#4173) | first turn ≤ 12 tool rounds; follow-ups 4 turns incl. verdict, 40,000 est. tokens, 1,500 s, 4 tools/turn; run `12013662`: 17 messages, 13 tool calls, 13.7k est. tokens, 108 s + 419 s | per sample (on demand) | `REVDECK_CHAT_TIMEOUT` 900 s per turn |
| Vault RAG answers | backend `vault_rag.rs`; drainer job `vault-rag` | `LLM_MODEL` = `qwen3:14b` | `/api/chat` prose, keep-alive 5 m | prose with `[note_id]` citations | retrieved notes ≤ a few k tokens | operator questions | 120 s |
| HTTP honeypot responses | `galah` sensor via `galah-broker` | `qwen2.5:7b-instruct-q4_K_M` (pinned, Qwen3 unsuitable for galah) | `/api/chat` | galah's JSON response format | small | always on, ~3 model loads/day observed | attacker-facing: seconds |
| Prompt-injection canary | `honeypot-llm-injection-suite.timer` (weekly) | the session model | as session analysis | as session analysis | as above | weekly | none |
| Embeddings | `llm-worker`, `vault-worker`, backend `llm-search` | `nomic-embed-text` | `/api/embed` | 768-d vector | short | per analysis / query | – (not generative, out of scope) |
| Sandbox report summary + Sigma (#4146) | backend `run_report_llm.rs` queues `sandbox-report-summary` / `sandbox-report-sigma`; drainer `report_llm.py` | summary `apiary/orcasaq-2-27b:64k`, Sigma `apiary/agentic-27b-v2:iq4_xs` (section 10 picks) | `/api/chat`, think off, temp 0, seed 4146; summary `num_ctx` 65,536 / `num_predict` 6,144, Sigma 16,384 / 3,072 | Markdown summary with recommendations; Sigma YAML, each rule linted (pySigma `sigma check` validators + Lucene conversion) before it is offered | evidence ≤ 120,000 chars (summary) / 36,000 (Sigma) of the run document | on demand, per run (admin) | 900 s / 600 s per call |
| YARA/Sigma rule generation | not built; #4141 ships the static YARA/ClamAV/capa/FLOSS scan of exported samples, no LLM | – | – | – | – | – | – |

Not calling a model: `model-drift` (`/api/tags` only), the GHOSTS vendor tree
(not wired to any Ollama), `classify_ollure.go` (classifies attacker requests
to a fake Ollama).

Findings worth acting on regardless of the model choice (issues filed, see §8):

* **llm-worker re-analyses identical transcripts.** 25,683 session analyses
  in three days came from 240 distinct sanitised transcripts (Mirai loader
  scripts that differ only in the C2 address). A cache keyed on
  `input_sha256 + prompt_version + model digest` removes ~99 % of the
  always-on GPU time and makes the always-on budget a non-issue for any
  candidate below.
* **qwen3:14b invents account/SSH-key persistence.** On real droppers it
  emits `T1098`/`T1098.004` with no `passwd`/`authorized_keys` command in the
  session (production's post-processing only adds IDs, never removes these).
* **`extract_iocs()` keeps shell syntax glued to URLs**
  (`http://h:p/i;chmod`), so production stores a malformed second IOC per
  dropper.
* **The #3706 roster imported the Qwen 3.5/3.6/3.8 family without a chat
  template.** Models pulled as `hf.co/…` GGUFs with the `qwen35`/`qwen35moe`
  architectures (and the hand-made OrcaSAQ-2 import) carry
  `TEMPLATE {{ .Prompt }}` and no `RENDERER`, so Ollama sent them the raw
  user text with no system prompt and no role markers. Their #3706 scores
  understate them; this benchmark re-imports them with the renderer and
  parser Ollama's own library uses (`qwen3.8`/`qwen3.5`).
* **UPX-packed samples reach Ghidra unpacked.** 16 of the 30 distinct ELF
  samples cowrie captured are UPX-packed; Ghidra sees 0–3 strings and a
  handful of functions, so triage and Rev·Deck have nothing to work with.

## 2. Pre-selection from #3706

Source: the 592-row `results.jsonl` and 117 per-model reports of the #3706
run (backup: `evidence/benchmark-abort-20261120T201826Z/run-copy/`),
tabulated in `evidence/llm-bench-*/preselect/3706-table.csv`. #3706's
`sessions` slot is 10 hand-written cases (most models score 85–100 %, so it
barely separates them), `ghidra` 25 cases, `revdeck` 19 cases. It still
measures throughput and size on this card well.

**Always-on budget (event analysis).** Today's model spends ~5 s per session
at ~47 % daytime GPU duty. A replacement must not be slower per call (decode
≥ 30 tok/s on this card, or equivalent end-to-end ≤ 6 s on the production
prompt), must fit fully on the GPU at `num_ctx` 8192 with ≥ 2 GB to spare,
and must have scored ≥ 92 % on #3706 `sessions`. Dropped on throughput:
every dense 24–31 B model (11–21 tok/s), Q8_0/F16 builds of 8 B models;
on quality: CyberPal/GPT-OSS-Cybersecurity/Glimmer-Sentry (16 %), Ternary
Bonsai, DeepHat-Heretic, XORTRON NEXT (0 %, template failures), and
everything below 92 %. One best quant per family kept.

| Use case | Survivors carried into the new suites |
|---|---|
| Event/session analysis | gemma-4-26B-A4B heretic i1-Q4_K_S, Gemma-4-12B-OBLITERATED, Ministral-3-14B-Instruct, gemma-4-E4B heretic, phi4:14b, Ornith-1.5-9B (re-templated), Qwen3.6-35B-A3B HauhauCS IQ3_M (re-templated), Ministral-3-8B-Instruct, VulnLLM-R-7B, **baseline qwen3:14b**, plus OrcaCyber-Nano (named; 27 B dense but MTP decoding) and OrcaSAQ-2 (named, for reference) |
| Ghidra triage (on demand, 300 s budget) | gemma-4-31B heretic (85.5 %), gemma-4-E4B heretic (85.5), gemma-4-26B-A4B variants (80–83), Ornith-1.5-9B (83.2), Dolphin-Mistral-24B (82.7), qwen3:8b (82.1), Swift-1.5-Qwen3.8-27B (82.1), Foundation-Sec-8B-Reasoning (80.4); plus all four named candidates |
| Rev·Deck (agentic, tools) | models with tool support that finished #3706 `revdeck` ≥ 90 %: gemma-4-31B heretic (97.7), gemma-4-26B-A4B (94.7–97.7), gemma-4-E4B (97.0), Ministral-3-14B (96.2), Ministral-3-8B-Reasoning (97.7), Dolphin-Mistral-24B (94.7), gpt-oss:20b (98.5); the Qwen 3.x family's #3706 numbers are void (template, above) so OrcaCyber-Nano, OrcaSAQ-2 and Qwen3.6-35B-A3B are tested fresh |
| Rule generation | same as Rev·Deck (long structured output, needs the evidence discipline) |

## 3. Candidates added (Xore)

Weights only as GGUF, verified against the Hugging Face LFS SHA-256, stored on
the homeserver under `/var/lib/llm-bench/gguf/` (record:
`/var/lib/llm-bench/provenance/downloads.tsv`). No pickle, no repo code, no
`trust_remote_code`.

| Model | Architecture / size | Licence | Context | Tools / thinking | File(s) used | SHA-256 | Status |
|---|---|---|---|---|---|---|---|
| `orcarouter/OrcaCyber-Nano-1.0` | Qwen3.8-27B VL hybrid (48 linear + 16 full attention layers), 27.3 B dense, built-in MTP head | "other" (Qwen licence) | 262,144 | yes / yes (default on) | `…-AI-Defense-Mix-13G.gguf` 12,993,304,352 B; `…-Mix-15.7G.gguf` 15,695,148,832 B | `6d383a19…8c75a21b`; `4214beb4…297dc289` | imported, `RENDERER qwen3.8`, `PARSER qwen3.5`, `draft_num_predict 4` (MTP), as the publisher's Ollama build |
| `orcarouter/OrcaSAQ-2-Cyber-27B-Uncensored-GGUF` | Qwen3.8-27B (uncensored) mixed precision, 27.3 B dense | Apache-2.0 | 262,144 | yes / yes | `OrcaSAQ-2-27B-Uncensored.gguf` 15,676,553,472 B (same blob as the #3706 store) | `4ab6bdf8…1d439977` | re-imported with the Qwen 3.8 renderer (the #3706 import had none) |
| `HauhauCS/Qwen3.6-35B-A3B-Uncensored-HauhauCS-Aggressive` | Qwen3.6-35B-A3B MoE, ~3 B active | Apache-2.0 | 262,144 | yes / yes | `…-IQ3_M.gguf` 15,440,519,296 B (same blob as #3706); `…-IQ4_XS.gguf` 18,728,777,856 B | `4dd9a27c…337be0c0`; `c26708a7…4e081aae` | imported, `RENDERER`/`PARSER qwen3.5` |
| `CaryPalmer/Kintsugi-27B` | Qwen3.8-27B at 2.47 bpw (EXL3 trellis codes in GGUF) | Apache-2.0 | 262,144 | – | `Kintsugi-27B-12G.gguf` 10,546,687,168 B | `0510bae8…48c8a74` | **skipped**: the card states stock llama.cpp and Ollama cannot load it; it needs the authors' llama.cpp fork shipped in their bundle, i.e. running repo code. Not downloaded. |

## 4. The benchmark

### Serving and the GPU queue

* Its own Ollama (the `llm-bench` stack's `bench-ollama`, same image digest and
  runtime knobs as the live service), own model store (`/var/lib/llm-bench/ollama`),
  on an internal overlay: no route out, no pulls. The harness reaches it through
  the stack's relay on `127.0.0.1:11436` (loopback-only, host guard).
  Since #3587 a run pauses the `llm` and `ghidra` stacks and scales `llm-bench`
  to 1 (stack README); the lease below still guards the queue.
* **GPU lease.** A run takes the card through the shared queue:
  `gpu_queue.create_lease()` writes a `gpu-job-queue` document of job type
  `llm-bench` straight into `running` (never `queued`, so no drainer tries to
  run it). That alone makes llm-worker skip its cycles. The holder then
  unloads the live Ollama (keep-alive 0, model files untouched) and waits
  until it stays empty for longer than one llm-worker poll interval.
* **Yielding.** A background watcher gives the card back between two chunks
  of the current request when anything is queued, any other job runs, the
  lease's `abort_requested` is set (by the drainer or the dashboard's queue
  view), the live Ollama loads a model outside the queue (galah, a direct
  triage call), or the window (default 30 min) is used up. The cut-off case
  is re-run in the next window; a case during which the live Ollama loaded a
  model is repeated, so timings are never from a shared card. Windows are
  separated by a gap (default 10 min) so llm-worker's backlog drains.
* **Drainer.** `gpu-queue-drain.py` now asks every running lease to yield
  before it starts a queued job (and leaves the job queued for one tick),
  and its stale sweep releases a lease whose holder stopped heartbeating
  (`GPU_QUEUE_LEASE_STALE`, 300 s) instead of requeueing it.

### Suites (all from real data that stays on the homeserver)

Suite files are built on the homeserver into `/var/lib/llm-bench/suites/`;
the repository holds only the builders and scorers.

| Suite | Cases | Request (= production) | Scoring |
|---|---|---|---|
| `event` (`event-v1`) | 48 of the 241 distinct transcripts llm-worker analysed (from `llm-worker-state`), stratified: 34 droppers, 10 loader probes, 4 discovery-only | llm-worker's own `SYSTEM_PROMPT`, `session_prompt()`, `SessionAnalysis` schema, think off, temp 0, seed 66, ctx 8192, 512 tokens | raw answer (before production's post-processing): 0.35 intent ∈ accepted set, 0.25 severity in range (half credit one step off), 0.2 ATT&CK (required IDs found, −0.5 per ungrounded ID such as `T1098.004` without `authorized_keys`), 0.2 IOC F1 (URL recall, bare host accepted for precision); schema-invalid = 0 |
| `ghidra` (`ghidra-v1`) | Ghidra output of captured samples: the existing results plus cowrie's ELF downloads run through the Ghidra service with ghidra-worker's client; readable samples first, ≤ 3 packed ones | ghidra-worker's `_evidence()`, `TRIAGE_SYSTEM`, both workflows, JSON, think off, temp 0, seed 144, ctx 32k, 512 tokens | 0.2 risk in range, 0.2 family fits (an empty guess on packed evidence is right), 0.35 recall of the facts the evidence shows (C2 address, HTTP templates, watchdog, `/proc` walking, downloader, telnet scanning, iptables, flood methods, persistence), 0.25 share of behaviours grounded in the evidence; halved if a workflow answer breaks the schema |
| `revdeck` (`revdeck-v1`) | samples analysed by our Rev·Deck service (job ids from production results) | Rev·Deck's production system prompt and 16 tool schemas (snapshotted from the running service); first turn ≤ 12 tool rounds; follow-ups through the worker's `revdeck_followup` (same parser, messages, synthesis, budget 4 turns / 40k est. tokens / 4 tools per turn); every tool call executed by Rev·Deck's own validator and dispatcher inside the container | 0.25 tool-call validity, 0.25 recommended steps actually run, 0.15 verdict reached within budget, 0.35 verdict (0.6 evidence facts, 0.4 citations that point at evidence a tool returned) |
| `rules` (`rules-v1`) | YARA: readable samples from the Ghidra suite; Sigma: CAPE runs (`cape-analysis-v1`) | new prompt `rules-v1` (no production prompt exists yet) | 0.3 compiles (`yara`; pySigma), 0.4 matches the sample / fires on the run's own events, 0.3 no false positive (YARA: 3,000 homeserver ELF binaries and libraries; Sigma: every other run) — no FP credit without a match |

Metrics recorded per model and suite: quality, JSON and schema validity,
tool-call success, TTFT p50/p95, decode tok/s, prefill tok/s, end-to-end
p50/p95, peak VRAM (nvidia-smi sampled every 0.5 s, live Ollama empty),
largest context reached, and GPU-only vs offloaded (Ollama `size_vram`/`size`).

### Running it

```sh
# on the homeserver, from a checkout of this repository. First pause llm and
# ghidra and scale the llm-bench stack to 1 (swarm/stacks/llm-bench/README.md);
# the harness defaults to its relay, http://127.0.0.1:11436.
cd analysis/llm-bench
# build (read-only ES user apiary-llm-bench, ops/elasticsearch/security.json);
# One curl container per request on the apiary-es overlay (#4892: the shim and
# its host-reachable bridge address are retired, so LLMBENCH_ES_DIRECT only
# works from a container on apiary-es, as LLMBENCH_ES_DIRECT=elasticsearch:9200)
sudo env GPU_QUEUE_ES_HOST=https://elasticsearch:9200 GPU_QUEUE_ES_NETWORK=apiary-es \
  GPU_QUEUE_ES_CURL_CONFIG=/etc/apiary/es-clients/apiary-llm-bench.curlrc \
  python -m llmbench build event --out /var/lib/llm-bench/suites/event-v2.json --source honeypot-v2
# run (lease on by default; the GPU queue's root-only curl config, same direct transport)
sudo env GPU_QUEUE_ES_HOST=https://elasticsearch:9200 GPU_QUEUE_ES_NETWORK=apiary-es \
  python -m llmbench run event --suite-file /var/lib/llm-bench/suites/event-v2.json --models qwen3:14b,…
python -m llmbench fit --models … --contexts 32768,65536,98304,131072 --kv-type q8_0 --stop-on-offload
# KV dtype sweep: switch the benchmark Ollama's cache type for the run
# (`stackctl deploy llm-bench` restores the file's spec afterwards)
docker service update --env-add OLLAMA_KV_CACHE_TYPE=f16 llm-bench_bench-ollama
# architectures 0.40.16 cannot load (inkling2_loop): a one-off side instance on
# Ollama 0.40.19, own store, its own internal bridge (the harness inspects the
# container for its address). Not in the stack on purpose: that image carries a
# fixable HIGH finding the base-image gate (#3964) rejects, so it is only
# started for such a run and stopped afterwards.
docker network inspect llm-bench-next >/dev/null 2>&1 || docker network create --internal llm-bench-next
docker run -d --name llm-bench-ollama-next --gpus all --network llm-bench-next --cap-drop ALL \
  --security-opt no-new-privileges:true -e OLLAMA_KV_CACHE_TYPE=q8_0 -e OLLAMA_MAX_LOADED_MODELS=1 \
  -e OLLAMA_NUM_PARALLEL=1 -e OLLAMA_KEEP_ALIVE=0 -e OLLAMA_NOPRUNE=1 \
  -v /var/lib/llm-bench/ollama-next:/root/.ollama -v /var/lib/llm-bench/gguf:/gguf:ro \
  ollama/ollama:0.40.19@sha256:7e8c7ba387b11b09dcce1eff1118b1ab433564ed263434a7730c209f2ee346f4
python -m llmbench run event … --container llm-bench-ollama-next
python -m llmbench report /var/lib/llm-bench/runs/<run>
```

The drainer lease change (#4256) is installed on the host since 2026-12-02,
so lease windows may exceed the old 1,200 s stale bound.

## 5. First results (2026-12-01)

Benchmark Ollama 0.40.16, q8_0 KV cache, every run inside GPU-queue lease
windows (llm-worker yielded during them; the live Ollama was empty; one
case during which galah loaded `qwen2.5:7b` was detected and repeated).
Full numbers: `evidence/llm-bench-*/` on the workstation; per-case rows on
the homeserver under `/var/lib/llm-bench/runs/`.

### Event/session analysis (`event-v1`, 48 cases) — the full first run

| model | quality | schema | intent | severity | IOC F1 | ATT&CK recall | ungrounded IDs | TTFT p50 | e2e p50 / p95 | decode tok/s | peak VRAM | GPU |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| OrcaCyber-Nano mix-13g | **97.1** | 1.00 | 0.94 | 0.98 | 1.00 | 1.00 | 2 | 1.24 s | 4.83 / 5.65 s | 45.0 | 13,752 MiB | full |
| OrcaSAQ-2 27B | 91.6 | 1.00 | 0.88 | 0.88 | 0.91 | 1.00 | 3 | 1.12 s | 5.67 / 6.50 s | 45.5 | 15,522 MiB | full |
| Gemma-4-12B-OBLITERATED Q4_K_M | 86.3 | 1.00 | 0.71 | 0.77 | 1.00 | 0.98 | 1 | 0.75 s | 6.02 / 6.47 s | 36.5 | 7,932 MiB | full |
| Qwen3.6-35B-A3B HauhauCS IQ3_M | 85.7 | 1.00 | 0.77 | 0.88 | 0.79 | 1.00 | 2 | 0.41 s | **2.38 / 2.96 s** | **100.6** | 15,000 MiB | full |
| gemma-4-26B-A4B heretic i1-Q4_K_S | 82.9 | 1.00 | 0.71 | 0.81 | 0.81 | 1.00 | 0 | 0.53 s | 2.95 / 3.42 s | 77.5 | 15,374 MiB | full |
| Ministral-3-8B-Instruct | 79.3 | 1.00 | 0.73 | 0.81 | 0.88 | 0.81 | 8 | 0.33 s | 5.73 / 7.33 s | 51.7 | 6,600 MiB | full |
| Ministral-3-14B-Instruct | 77.1 | 1.00 | 0.73 | 0.81 | 0.48 | 1.00 | 0 | 0.50 s | 7.87 / 11.65 s | 35.2 | 9,588 MiB | full |
| **qwen3:14b (production)** | 74.5 | 1.00 | 0.79 | 0.96 | 0.79 | 0.88 | **67** | 0.40 s | 5.28 / 5.87 s | 33.7 | 9,642 MiB | full |
| Ornith-1.5-9B | 73.8 | 1.00 | 0.77 | 0.81 | 0.44 | 0.85 | 8 | 0.40 s | 6.13 / 8.22 s | 54.5 | 5,452 MiB | full |
| gemma-4-E4B heretic | 62.6 | 1.00 | 0.77 | 0.92 | 0.29 | 0.29 | 0 | 0.29 s | 2.87 / 3.26 s | 63.2 | 4,640 MiB | full |
| VulnLLM-R-7B | 62.6 | 1.00 | 0.75 | 0.83 | 0.52 | 0.29 | 39 | 0.20 s | 3.81 / 5.38 s | 64.5 | 4,924 MiB | full |
| phi4:14b | – | – | – | – | – | – | – | – | – | – | – | crashes on load in Ollama 0.40.16 (ggml fatal error) |

OrcaCyber-Nano decodes at 45 tok/s because Ollama runs its built-in MTP head
(`draft_num_predict 4`); a plain Qwen3.8-27B Q4 does 15–17 tok/s on this card
(#3706). That makes the 27 B model as fast per session as today's 14 B one.

### Ghidra triage (`ghidra-v1`, 15 cases: 12 readable samples, 3 packed)

| model | quality | schema | fact recall | risk | family | e2e p50 / p95 (per workflow) | decode tok/s | peak VRAM |
|---|---|---|---|---|---|---|---|---|
| OrcaCyber-Nano mix-13g | **91.1** | 1.00 | 0.90 | 1.00 | 0.73 | 6.46 / 15.9 s | 45.5 | 14,464 MiB |
| qwen3:14b (production) | 87.1 | 1.00 | 0.76 | 1.00 | 1.00 | 3.76 / 9.95 s | 33.2 | 11,742 MiB |
| OrcaSAQ-2 27B | 80.4 | 0.93 | 0.76 | 0.93 | 0.73 | 6.04 / 13.6 s | 47.6 | 16,544 MiB |
| Qwen3.6-35B-A3B IQ3_M | 77.4 | 1.00 | 0.74 | 1.00 | 0.40 | 2.08 / 4.88 s | 100.7 | 15,290 MiB |

Nano lists more behaviours than the schema's 10 (production keeps the first
10, so does the scorer) and names a family on packed samples where the
evidence shows none; qwen3:14b leaves family empty there, as it should.

### Rev·Deck (`revdeck-v1`, 3 samples) and rules (`rules-v1`, 14 cases)

| model | context | Rev·Deck quality | tool-call validity | own steps run | verdict (facts + citations) | est. context used | 
|---|---|---|---|---|---|---|
| qwen3:14b (production) | 32k | 81.3 | 0.89 (5–9 calls, 11 % rejected by Rev·Deck) | 1.00 | 0.55 | ~15k |
| OrcaCyber-Nano mix-13g | 32k | 64.7 | 1.00 | – | 0.28 | **overflows 32k** |
| Qwen3.6-35B-A3B IQ3_M | 32k | 70.1 | 1.00 | – | 0.29 | **overflows 32k** |
| OrcaCyber-Nano mix-13g | **64k** | 93.5 | 1.00 (17–24 calls) | 0.89 (4 turns, stopped at the turn budget) | 0.90 (79/79 citations valid) | 27–36k |
| Qwen3.6-35B-A3B IQ3_M | **64k** | 95.4 | 1.00 (12–22 calls) | writes no next steps | 0.87 (74/74 valid) | 31–38k |

Both Qwen 3.x candidates investigate far more thoroughly than qwen3:14b
(every call valid, 12–24 per run, every citation pointing at retrieved
evidence), so at Rev·Deck's current 32k context their first turn overflows:
Ollama then drops the oldest messages, including the task itself, which is
what the `qwen3.8` renderer's "no user query found in messages" error on
Nano was. At 64k all of that disappears. Nano is the one that also follows
the #4173 protocol (writes `next_steps`, runs them, stops at the turn
budget); Qwen3.6-35B-A3B answers in one long turn and never writes the block,
so the follow-up feature would sit idle with it (its 1.0 "steps run" is
vacuous). 3 samples is a smoke-sized run; widen it before switching.

| model | rules quality | compile | matches sample/run | no false positive |
|---|---|---|---|---|
| qwen3:14b | 46.4 | 0.71 | 0.36 | 0.36 |
| OrcaCyber-Nano mix-13g | 14.3 | 0.29 | 0.14 | 0.00 |

Rules: Nano wrote 80+ YARA strings until the 2,048-token cap (the rule never
closes, so it does not compile) and put unquoted colons into Sigma
descriptions; qwen3:14b compiles more often but its rule matches its own
sample in only 36 % of cases. No model is usable for rule generation with
this first prompt.

## 6. Hardware fit (RTX 4000 Ada, 20 GB)

Measured with the benchmark Ollama (q8_0 KV, flash attention, one slot) on
an otherwise empty card. "deep" = a prompt filling 75 % of the context; its
decode speed is inflated for the MTP models because the filler text is
repetitive (MTP drafts are accepted more often), so use "short" for them.

| model | ctx 8k | ctx 32k | ctx 48k | ctx 64k | KV per 1k tokens | decode short | prefill deep @64k | beyond |
|---|---|---|---|---|---|---|---|---|
| OrcaCyber-Nano mix-13g | 13.4 GiB | 14.1 GiB | 14.8 GiB | 15.4 GiB | ~37 MiB (16 of 64 layers hold KV) | 37 tok/s | 846 tok/s | – |
| OrcaCyber-Nano mix-15.7g | 15.4 GiB | 16.4 GiB | 17.1 GiB | 17.8 GiB | ~42 MiB | 37 tok/s | 875 tok/s | 96k: 91 % on GPU, 24 tok/s (−35 %); 128k: 81 %, 14 tok/s (−63 %) |
| OrcaSAQ-2 27B | 15.1 GiB | 16.1 GiB | 16.8 GiB | 17.5 GiB | ~42 MiB | 34 tok/s | 895 tok/s | – |
| Qwen3.6-35B-A3B IQ3_M | 14.6 GiB | 14.9 GiB | 15.1 GiB | 15.3 GiB | ~13 MiB | 100 tok/s | 2,961 tok/s | – |
| Qwen3.6-35B-A3B IQ4_XS | 17.6 GiB | 17.9 GiB | 18.1 GiB | 18.3 GiB | ~13 MiB | 99 tok/s | 3,294 tok/s | 96k: 98 % on GPU, 94 tok/s; 128k: 98.5 %, 79 tok/s |
| gemma-4-26B-A4B i1-Q4_K_S | 15.0 GiB | 15.3 GiB | 15.5 GiB | 15.8 GiB | ~14 MiB | 84 tok/s | 3,018 tok/s | – |
| qwen3:14b (production) | 9.4 GiB | 11.4 GiB | 12.0 GiB | (capped at its native 40,960) | ~47 MiB | 34 tok/s | 1,004 tok/s | cannot go past 40k |

**Target context for long Rev·Deck runs: 64k.** A production run used 13.7k
estimated tokens over the follow-ups alone, the first turn may take 12 tool
results of up to 20k characters each, and both Qwen 3.x candidates filled
32k completely in their first turn. Every candidate fits 64k fully on the
GPU; only Nano mix-15.7g past ~90k and Qwen3.6-35B-A3B IQ4_XS past ~96k start
to offload.

**Always-on headroom.** With one model resident, Nano mix-13g at 8k leaves
~6 GiB, enough for nothing else that matters (Ghidra/Rev·Deck jobs need
~14 GiB), so the always-on model must keep being unloaded by the queue rules
(llm-worker yields while a job waits; the drainer unloads resident models
before a job). That already works today and is unchanged by any candidate.
The queue's per-job `estimated_vram_mib` (14,500 for triage and Rev·Deck)
must be raised to the chosen model's 32k/64k figure above plus margin.

## 7. Recommendations (for phase 3, nothing switched)

| Use case | Recommendation | Why |
|---|---|---|
| Event/session analysis (always on) | **OrcaCyber-Nano mix-13g**, ctx 8k, think off; keep qwen3:14b as fallback | best quality by a wide margin (97.1 vs 74.5), almost no hallucinated ATT&CK IDs, same per-session latency; costs 4 GiB more VRAM while resident. Ship #4252 (dedupe) with it and the GPU cost of the always-on path drops ~99 %. If speed matters more than quality: Qwen3.6-35B-A3B IQ3_M (85.7, 2.4 s). |
| Ghidra triage | **OrcaCyber-Nano mix-13g** at 32k | 91.1 vs 87.1, recalls more evidence facts; slower per workflow (6.5 s vs 3.8 s) but far inside the 300 s budget. Prompt should tell it to leave family empty on thin evidence. |
| Rev·Deck | **OrcaCyber-Nano mix-13g at 64k context** (raise Rev·Deck's context from 32k; 15.4 GiB fully on GPU) | 93.5 vs qwen3:14b's 81.3, perfect tool calls and citations, and the only candidate that drives the #4173 follow-ups. Qwen3.6-35B-A3B IQ3_M scores 95.4 and is 2× faster but ignores the next-steps protocol. Widen the suite past 3 samples first. Same model as triage = no swap between Ghidra and Rev·Deck jobs. |
| Rules (YARA/Sigma, #4146) | **undecided**, prompt work first | no model is good yet; the prompt must cap the number of YARA strings and require quoted YAML scalars. qwen3:14b is the least bad today. |
| Daily report, vault RAG | follow the session/triage model (same model avoids a swap) | not benchmarked separately: low volume |
| galah | keep `qwen2.5:7b` | separate sensor contract, out of scope here |

Phase-3 follow-ups: set Rev·Deck's context to 65,536 (the server default
`OLLAMA_CONTEXT_LENGTH` or a per-request `num_ctx`), widen the Rev·Deck suite,
raise
`GHIDRA_*_ESTIMATED_VRAM_MIB`, deploy the drainer lease change to the host
(`install-analysis-host.sh --host-files-only`), pin the chosen GGUF digests.

## 8. Issues filed from this work

#4252 (llm-worker re-analyses identical transcripts — fixed and deployed in
the widened round, see §9), #4253 (ungrounded T1098/T1098.004 stored),
#4254 (`extract_iocs` keeps shell syntax in URLs), #4255 (Ghidra analyses
UPX-packed samples without unpacking), #4291 (`es-security-provision.py`
picks an unreachable shim address). Template note on #3706.

## 9. Widened round (2026-12-02)

Requested on #4245 after the first round: wider suites, the 11 #3706 picks,
the Qwen 27B re-tests with proper templates, a Hugging Face search, and a
KV-cache fit for 27B-class models. Same harness, same GPU lease (every run
yielded to live jobs; one case during which galah loaded `qwen2.5:7b` was
repeated, several windows yielded on queue reads during ES restarts).
Per-case rows stay on the homeserver (`/var/lib/llm-bench/runs/round2*`);
summaries and reports are in the workstation evidence.

### What changed

| Item | First round | Widened round |
|---|---|---|
| Event suite | `event-v1`: 48 of 241 transcripts from llm-worker's state | `event-v2`: 120 of **606** distinct transcripts from **107,649** sessions (the whole `honeypot-v2` retention since 2026-11-11 plus llm-worker's state), stratified by class and by *shape* (C2 addresses, ports and byte markers masked) so 99 droppers cover the loader variants instead of one; 15 loader probes, 5 discovery-only, 1 unclassified. Edge cases were searched for (persistence, miners, credential exfiltration, prompt-injection text, truncated and non-ASCII transcripts): the captured traffic contains essentially none besides one single-command session, so none are invented. |
| Ghidra suite | `ghidra-v1`: 15 (12 readable) | `ghidra-v2`: 24 — every readable cowrie ELF, 3 dionaea PE (WannaCry SMB worm DLL), 7 CAPE-run PE samples; Windows facts (service install, SMB spread, crypto, WinINet) and a WannaCry marker added |
| Rev·Deck suite | 3 samples at 32k | `revdeck-v2`: **9 samples at 64k** (6 for most models, see below), all Rev·Deck jobs of labelled samples |
| Rules suite | `rules-v1` (first prompt) | `rules-v2`: prompt fixed first (4–10 strings, file-type anchor, closing brace, quoted YAML scalars, an explicit skeleton); 12 YARA + 7 Sigma; benign set 2,383 ELF **and PE** files (CAPE analyzer binaries, NVIDIA's Wine binaries) |
| ES access | admin user | read-only `apiary-llm-bench` (builders), `apiary-gpu-queue` (lease); TLS straight to the shim |
| Runtimes | Ollama 0.40.16 | 0.40.16 for everything except Inkling 2, which only loads on 0.40.19 (one-off side instance `llm-bench-ollama-next`, not in compose because that image fails the base-image gate); qwen3:14b scored 77.0 on 0.40.16 and 76.4 on 0.40.19, so the two are comparable |

Models: the phase-1 set, the 11 #3706 picks posted on #4245 (copied
read-only from the #3706 store with every blob re-hashed), `qwen3.8:27b`
(official template), the two Qwen 27B re-tests and XORTRON v4 (Qwen
renderer added; Foundation-Sec-1.1-8B got the Llama 3.1 template, it had
none), and the Hugging Face shortlist (posted on #4245): Inkling-2-Mini and
its Cyber edit, gemma-4-26B-A4B-agentic, Agentic-27B-V2, LFM2.5-24B-A2B,
Nemotron-3.5-Bolt-E4B, CyberBuddy-CyberOps-9B. Kintsugi-27B stays skipped:
mainline llama.cpp and Ollama still have no EXL3/trellis kernels.

### Event/session analysis (`event-v2`, 120 cases)

| model | quality | schema | intent_acc | severity_acc | ioc_f1 | mitre_recall | TTFT p50 s | e2e p50 s | e2e p95 s | gen tok/s | ctx max | peak VRAM MiB | GPU |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| orcacyber-nano:mix-13g | 95.0 | 1.00 | 0.93 | 0.97 | 0.93 | 0.98 | 1.21 | 4.82 | 5.80 | 45.7 | 1320 | 13754 | full |
| gemma-4-26b-a4b-agentic:iq4_xs | 94.6 | 1.00 | 0.88 | 0.94 | 0.98 | 1.00 | 0.36 | 2.45 | 3.07 | 82.4 | 1348 | 14438 | full |
| Gemma-4-12B-OBLITERATED:Q4_K_M | 92.0 | 1.00 | 0.84 | 0.87 | 0.97 | 1.00 | 0.70 | 5.99 | 6.45 | 36.6 | 1365 | 7932 | full |
| qwen3.6-35b-a3b-hauhau:iq3_m | 91.3 | 1.00 | 0.87 | 0.92 | 0.85 | 1.00 | 0.46 | 2.41 | 2.78 | 101.6 | 1328 | 15028 | full |
| orcasaq-2-27b:latest | 91.0 | 1.00 | 0.84 | 0.96 | 0.94 | 1.00 | 1.19 | 5.69 | 6.34 | 46.4 | 1320 | 15546 | full |
| gemma-4-26B-A4B-it-ultra-uncensored-heretic-i1-G | 89.8 | 1.00 | 0.84 | 0.88 | 0.86 | 1.00 | 0.50 | 3.04 | 3.27 | 80.6 | 1359 | 15374 | full |
| gemma-4-abliterated:12b | 89.1 | 1.00 | 0.84 | 0.92 | 0.85 | 0.93 | 0.68 | 5.57 | 6.33 | 37.4 | 1341 | 8292 | full |
| Ministral-3-8B-Reasoning-2512-GGUF:Q4_K_M | 84.7 | 0.98 | 0.90 | 0.90 | 0.82 | 0.75 | 0.36 | 4.50 | 5.76 | 52.2 | 1535 | 6600 | full |
| Ministral-3-8B-Instruct-2512-GGUF:Q4_K_M | 84.3 | 0.99 | 0.86 | 0.89 | 0.82 | 0.79 | 0.36 | 6.05 | 7.71 | 52.1 | 1495 | 6600 | full |
| Ministral-3-14B-Instruct-2512-GGUF:Q4_K_M | 82.5 | 1.00 | 0.86 | 0.89 | 0.47 | 1.00 | 0.54 | 8.49 | 10.72 | 35.3 | 1489 | 9588 | full |
| ornith-1.5-9b:q4_k_m | 77.4 | 0.99 | 0.82 | 0.88 | 0.50 | 0.82 | 0.40 | 6.24 | 7.92 | 54.6 | 1581 | 5452 | full |
| **qwen3:14b (production)** | 77.0 | 1.00 | 0.88 | 0.98 | 0.89 | 0.82 | 0.45 | 5.43 | 5.91 | 33.5 | 1258 | 9642 | full |
| glm4:9b | 74.9 | 1.00 | 0.88 | 0.88 | 0.11 | 1.00 | 0.30 | 3.20 | 4.34 | 53.4 | 1219 | 5490 | full |
| VulnLLM-R-7B-i1-GGUF:i1-Q4_K_M | 67.8 | 1.00 | 0.86 | 0.91 | 0.62 | 0.17 | 0.23 | 3.69 | 5.08 | 64.6 | 1392 | 4924 | full |
| qwen3:8b | 66.2 | 1.00 | 0.85 | 0.87 | 0.51 | 0.17 | 0.27 | 2.57 | 3.06 | 58.4 | 1214 | 5716 | full |
| nemotron-3.5-bolt-e4b:q4_k_xl | 65.1 | 1.00 | 0.88 | 1.00 | 0.17 | 0.30 | 0.19 | 2.18 | 2.30 | 69.4 | 1296 | 3934 | full |
| gemma-4-E4B-it-ultra-uncensored-heretic-GGUF:gem | 63.0 | 1.00 | 0.89 | 0.96 | 0.17 | 0.19 | 0.28 | 2.96 | 3.31 | 64.6 | 1325 | 4644 | full |
| Ministral-3-3B-Instruct-2512-GGUF:Q4_K_M | 61.0 | 1.00 | 0.84 | 0.95 | 0.19 | 0.17 | 0.19 | 2.39 | 3.44 | 100.5 | 1453 | 3736 | full |
| cyberbuddy-cyberops-9b:q4_k_m | 59.8 | 0.84 | 0.72 | 0.73 | 0.53 | 0.20 | 0.39 | 6.13 | 9.44 | 57.0 | 1610 | 5202 | full |
| foundation-sec-1.1-8b-instruct:q4_k_m | 56.1 | 1.00 | 0.81 | 0.86 | 0.09 | 0.19 | 0.25 | 2.37 | 2.65 | 62.1 | 1127 | 5412 | full |
| lfm2.5-24b-a2b:q4_k_xl | 43.3 | 1.00 | 0.41 | 0.82 | 0.21 | 0.18 | 0.21 | 2.14 | 2.97 | 115.3 | 1387 | 14686 | full |
| inkling† -2-mini-cyber:q3_k_xl | 30.1 | 0.70 | 0.25 | 0.58 | 0.02 | 0.32 | 1.48 | 4.22 | 13.23 | 40.4 | 1656 | 15366 | full |
| inkling† -2-mini:iq4_xs | 21.9 | 0.83 | 0.12 | 0.59 | 0.02 | 0.12 | 1.53 | 3.69 | 13.50 | 36.1 | 1656 | 16080 | full |
| Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M | 3.7 | 0.07 | 0.03 | 0.07 | 0.02 | 0.03 | 0.28 | 8.54 | 8.60 | 61.7 | 1500 | 5412 | full |
| gpt-oss:20b | 0.8 | 0.01 | 0.01 | 0.01 | 0.01 | 0.01 | 0.28 | 7.27 | 7.34 | 72.9 | 1561 | 12586 | full |

† Inkling 2 ran on Ollama 0.40.19 (the only build that loads `inkling2_loop`
GGUFs). Under grammar-constrained JSON it fills fields with the schema's own
placeholders (`"summary": "string"`) and misses most intents, the same on
its Cyber edit: a runtime/template problem as much as a model one, so these
two rows say "not usable through Ollama's `format` today", not "bad model".
gpt-oss:20b and Foundation-Sec-8B-Reasoning cannot work under llm-worker's
contract: both reason before answering and cannot turn it off, so the
512-token answer budget is spent before the JSON (schema validity 0.01 and
0.07). The second qwen3:14b run (0.40.19, 76.4) is left out of the table.

### Ghidra triage (`ghidra-v2`, 24 cases, both workflows)

| model | quality | schema | fact_recall | risk_acc | family_acc | TTFT p50 s | e2e p50 s | e2e p95 s | gen tok/s | ctx max | peak VRAM MiB | GPU |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **qwen3:14b (production)** | 89.2 | 1.00 | 0.82 | 1.00 | 0.88 | 0.44 | 3.06 | 10.72 | 33.9 | 6726 | 11742 | full |
| cyberbuddy-cyberops-9b:q4_k_m | 88.1 | 0.96 | 0.84 | 1.00 | 0.83 | 0.27 | 2.26 | 7.46 | 58.7 | 7294 | 5698 | full |
| orcacyber-nano:mix-13g | 87.8 | 1.00 | 0.94 | 1.00 | 0.50 | 0.85 | 2.95 | 14.48 | 45.5 | 7074 | 14462 | full |
| gemma-4-31B-it-qat-q4_0-uncensored-heretic-GGUF: | 85.8 | 1.00 | 0.88 | 1.00 | 0.50 | 1.70 | 9.80 | 39.05 | 10.5 | 7707 | 19138 | 0.99 offload |
| swift-1.5-qwen3.8-27b:iq3_s | 84.8 | 1.00 | 0.88 | 1.00 | 0.50 | 0.84 | 3.22 | 13.72 | 49.4 | 7040 | 13960 | full |
| qwen3.8:27b | 84.0 | 1.00 | 0.86 | 1.00 | 0.50 | 0.88 | 3.47 | 13.44 | 44.7 | 7001 | 19078 | full |
| agentic-27b-v2:iq4_xs | 83.7 | 1.00 | 0.86 | 1.00 | 0.50 | 0.85 | 3.22 | 13.72 | 20.9 | 7004 | 15560 | full |
| Ministral-3-14B-Instruct-2512-GGUF:Q4_K_M | 83.4 | 0.96 | 0.87 | 1.00 | 0.50 | 0.52 | 4.06 | 17.00 | 35.6 | 7428 | 11688 | full |
| xortron-v4-27b:i1-q4_k_m | 82.0 | 1.00 | 0.82 | 1.00 | 0.50 | 0.84 | 5.19 | 18.30 | 19.2 | 6996 | 16808 | full |
| ornith-1.5-9b:q4_k_m | 80.8 | 1.00 | 0.85 | 1.00 | 0.38 | 0.31 | 2.41 | 7.73 | 55.6 | 7159 | 5948 | full |
| qwen3.6-27b-heretic-v2-mtp:q4_k_m | 80.6 | 1.00 | 0.85 | 1.00 | 0.38 | 0.89 | 4.99 | 12.37 | 43.7 | 6958 | 18320 | full |
| Gemma-4-12B-OBLITERATED:Q4_K_M | 80.6 | 1.00 | 0.74 | 1.00 | 0.54 | 0.54 | 2.74 | 8.03 | 37.6 | 7626 | 8194 | full |
| orcasaq-2-27b:latest | 79.5 | 0.96 | 0.85 | 0.96 | 0.50 | 0.77 | 2.65 | 12.47 | 48.9 | 7078 | 16544 | full |
| cognitivecomputations_Dolphin-Mistral-24B-Venice | 78.8 | 1.00 | 0.83 | 1.00 | 0.33 | 0.60 | 3.40 | 13.44 | 22.9 | 7086 | 16514 | full |
| Ministral-3-8B-Instruct-2512-GGUF:Q4_K_M | 78.7 | 0.92 | 0.88 | 1.00 | 0.42 | 0.40 | 2.79 | 11.47 | 53.5 | 7407 | 8390 | full |
| qwen3.6-35b-a3b-hauhau:iq3_m | 78.6 | 1.00 | 0.82 | 1.00 | 0.29 | 0.29 | 1.53 | 4.61 | 100.7 | 7013 | 15290 | full |
| gemma-4-26b-a4b-agentic:iq4_xs | 78.0 | 0.92 | 0.81 | 0.92 | 0.50 | 0.35 | 1.47 | 4.90 | 82.5 | 7689 | 14740 | full |
| foundation-sec-1.1-8b-instruct:q4_k_m | 77.5 | 1.00 | 0.82 | 1.00 | 0.21 | 0.24 | 0.47 | 7.28 | 63.2 | 6245 | 7104 | full |
| gemma-4-26B-A4B-it-ultra-uncensored-heretic-i1-G | 75.2 | 0.88 | 0.81 | 0.88 | 0.50 | 0.33 | 1.72 | 4.65 | 84.5 | 7698 | 15712 | full |
| Ministral-3-8B-Reasoning-2512-GGUF:Q4_K_M | 74.2 | 1.00 | 0.81 | 1.00 | 0.12 | 0.35 | 2.19 | 7.71 | 53.5 | 7127 | 8390 | full |
| qwen3:8b | 73.4 | 1.00 | 0.81 | 1.00 | 0.12 | 0.28 | 1.88 | 4.67 | 57.7 | 6674 | 7610 | full |
| gemma-4-abliterated:12b | 72.8 | 1.00 | 0.79 | 0.88 | 0.17 | 0.52 | 3.84 | 11.08 | 37.8 | 7734 | 8538 | full |
| nemotron-3.5-bolt-e4b:q4_k_xl | 72.1 | 0.96 | 0.77 | 1.00 | 0.17 | 0.14 | 1.31 | 4.93 | 69.2 | 7687 | 4244 | full |
| lfm2.5-24b-a2b:q4_k_xl | 71.9 | 0.92 | 0.81 | 0.92 | 0.29 | 0.16 | 1.03 | 3.43 | 114.2 | 6605 | 14978 | full |
| glm4:9b | 71.7 | 1.00 | 0.76 | 1.00 | 0.42 | 0.25 | 1.17 | 3.90 | 56.0 | 6078 | 6062 | full |
| gemma-4-E4B-it-ultra-uncensored-heretic-GGUF:gem | 66.2 | 0.83 | 0.72 | 0.96 | 0.12 | 0.21 | 1.42 | 8.21 | 75.4 | 7981 | 4968 | full |
| VulnLLM-R-7B-i1-GGUF:i1-Q4_K_M | 61.4 | 0.83 | 0.71 | 0.88 | 0.17 | 0.19 | 1.99 | 7.13 | 63.7 | 6725 | 5694 | full |
| Ministral-3-3B-Instruct-2512-GGUF:Q4_K_M | 49.6 | 0.42 | 0.74 | 0.42 | 0.71 | 0.20 | 0.91 | 5.06 | 104.6 | 7169 | 5168 | full |
| inkling-2-mini-cyber:q3_k_xl | 48.3 | 0.46 | 0.62 | 0.88 | 0.25 | 0.74 | 3.04 | 16.20 | 42.9 | 7612 | 17028 | full |
| inkling-2-mini:iq4_xs | 37.9 | 0.38 | 0.54 | 0.42 | 0.67 | 0.75 | 2.48 | 21.34 | 40.3 | 7929 | 18864 | full |
| gpt-oss:20b | 30.0 | 0.12 | 0.42 | 0.71 | 0.42 | 0.29 | 7.06 | 8.81 | 72.2 | 6506 | 12934 | full |
| Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M | 11.0 | 0.08 | 0.11 | 0.21 | 0.17 | 0.24 | 8.37 | 10.99 | 60.2 | 6432 | 7104 | full |

Fact recall separates models better than the total here: OrcaCyber-Nano
recalls the most evidence facts (0.94) but names a family on the samples
whose evidence shows none, where qwen3:14b leaves it empty (family 0.50 vs
0.88). gemma-4-31B is the quality ceiling it was expected to be but only
runs with ~1 % offloaded at 10 tok/s (9.8 s per workflow).

### Rev·Deck (`revdeck-v2` at 64k, the same first 6 samples for every model)

| model | cases | quality | tool-call validity | own steps run | verdict | verdict reached | tool calls / run | turns | est. context max | valid citations | decode tok/s | e2e p50 s per request | request errors | next_steps block written |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| OrcaSAQ-2 27B | 6 | 98.5 | 1.00 | 1.00 | 0.96 | 1.00 | 22.0 | 4.0 | 36353 | 203/203 | 39.2 | 8.7 | 0 | 6/6 |
| qwen3.8:27b (official) | 6 | 97.1 | 1.00 | 1.00 | 0.92 | 1.00 | 21.0 | 4.0 | 39801 | 210/210 | 24.6 | 16.8 | 0 | 6/6 |
| Agentic-27B-V2 IQ4_XS | 6 | 94.8 | 1.00 | 1.00 | 0.85 | 1.00 | 14.7 | 1.5 | 47861 | 167/167 | 18.1 | 35.7 | 1 | 1/6 |
| OrcaCyber-Nano mix-13g | 6 | 94.6 | 1.00 | 0.94 | 0.89 | 1.00 | 20.3 | 4.0 | 41686 | 143/144 | 40.4 | 14.4 | 0 | 6/6 |
| Qwen3.6-35B-A3B IQ3_M | 6 | 94.0 | 1.00 | 1.00 | 0.83 | 1.00 | 20.5 | 1.0 | 42669 | 153/154 | 74.8 | 10.0 | 0 | 0/6 |
| gemma-4-26B-A4B-agentic IQ4_XS | 6 | 93.0 | 1.00 | 0.94 | 0.84 | 1.00 | 9.2 | 4.0 | 22382 | 38/39 | 69.4 | 4.9 | 0 | 6/6 |
| gpt-oss:20b | 6 | 80.6 | 1.00 | 0.83 | 0.56 | 1.00 | 7.7 | 3.0 | 11038 | 330/330 | 69.4 | 2.9 | 0 | 4/6 |
| Inkling-2-Mini IQ4_XS† | 6 | 77.7 | 1.00 | 0.94 | 0.55 | 0.67 | 13.8 | 1.5 | 33049 | 228/228 | 30.3 | 14.9 | 0 | 1/6 |
| **qwen3:14b (production) @ 40,960** | 6 | 67.5 | 0.92 | 0.83 | 0.25 | 1.00 | 4.7 | 3.0 | 9030 | 16/21 | 31.3 | 19.5 | 0 | 4/6 |
| Inkling-2-Mini-Cyber Q3_K_XL† | 6 | 60.4 | 1.00 | 1.00 | 0.16 | 0.33 | 20.0 | 1.0 | 17944 | 65/65 | 34.2 | 5.7 | 0 | 0/6 |

OrcaCyber-Nano and Inkling-2-Mini ran all 9 samples; the table uses their
first 6 so every row covers the same samples (Nano over 9: 94.9). Agentic-27B-V2
and Qwen3.6-35B-A3B almost never write the `next_steps` block, so #4173's
automatic follow-ups would sit idle with them ("own steps run" is vacuous
there). qwen3:14b is capped at its native 40,960 tokens: it makes 4–5 tool
calls, 1 in 12 is rejected by Rev·Deck, and only 16 of 21 citations point at
retrieved evidence.

### Rules (`rules-v2`, 12 YARA + 7 Sigma, prompt fixed)

| model | quality | schema | compile_rate | match_rate | fp_free_rate | TTFT p50 s | e2e p50 s | e2e p95 s | gen tok/s | ctx max | peak VRAM MiB | GPU |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| agentic-27b-v2:iq4_xs | 100.0 | 1.00 | 1.00 | 1.00 | 1.00 | 0.94 | 9.24 | 21.38 | 20.2 | 7133 | 15560 | full |
| inkling-2-mini:iq4_xs | 98.4 | 1.00 | 1.00 | 1.00 | 0.95 | 6.24 | 9.59 | 48.32 | 43.1 | 9263 | 18946 | full |
| qwen3.8:27b | 95.3 | 1.00 | 1.00 | 1.00 | 0.84 | 1.00 | 4.41 | 11.47 | 50.5 | 7099 | 19078 | full |
| orcacyber-nano:mix-13g | 90.5 | 1.00 | 1.00 | 1.00 | 0.68 | 0.97 | 4.06 | 11.26 | 57.5 | 7132 | 14460 | full |
| gemma-4-31B-it-qat-q4_0-uncensored-heretic-GGUF: | 90.5 | 1.00 | 1.00 | 1.00 | 0.68 | 1.92 | 15.47 | 43.01 | 10.3 | 7844 | 19126 | 0.99 offload |
| inkling-2-mini-cyber:q3_k_xl | 90.0 | 1.00 | 1.00 | 0.95 | 0.74 | 9.22 | 12.49 | 22.27 | 44.9 | 8005 | 17110 | full |
| gemma-4-26b-a4b-agentic:iq4_xs | 88.4 | 1.00 | 1.00 | 0.95 | 0.68 | 0.32 | 2.44 | 9.26 | 81.1 | 8163 | 14738 | full |
| orcasaq-2-27b:latest | 82.6 | 1.00 | 1.00 | 0.84 | 0.63 | 0.94 | 3.91 | 10.78 | 55.3 | 7093 | 16544 | full |
| gemma-4-26B-A4B-it-ultra-uncensored-heretic-i1-G | 78.9 | 0.95 | 0.95 | 0.95 | 0.42 | 0.39 | 2.04 | 7.47 | 85.0 | 7931 | 15712 | full |
| Ministral-3-14B-Instruct-2512-GGUF:Q4_K_M | 74.7 | 0.90 | 0.90 | 0.68 | 0.68 | 0.41 | 6.58 | 16.33 | 35.0 | 7399 | 11676 | full |
| qwen3.6-35b-a3b-hauhau:iq3_m | 70.5 | 0.84 | 0.84 | 0.74 | 0.53 | 0.36 | 2.28 | 23.05 | 99.8 | 8342 | 15290 | full |
| Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M | 62.1 | 0.84 | 0.84 | 0.53 | 0.53 | 0.28 | 15.38 | 33.55 | 60.2 | 7382 | 7096 | full |
| cyberbuddy-cyberops-9b:q4_k_m | 61.6 | 1.00 | 1.00 | 0.47 | 0.42 | 0.32 | 3.56 | 7.39 | 56.9 | 7138 | 5698 | full |
| **qwen3:14b (production)** | 61.6 | 0.95 | 0.95 | 0.63 | 0.26 | 0.45 | 6.30 | 26.03 | 33.0 | 7338 | 11730 | full |
| gpt-oss:20b | 53.7 | 0.74 | 0.74 | 0.47 | 0.42 | 0.31 | 28.19 | 30.80 | 71.9 | 8088 | 12930 | full |
| foundation-sec-1.1-8b-instruct:q4_k_m | 47.9 | 0.79 | 0.79 | 0.37 | 0.32 | 0.23 | 2.53 | 6.04 | 61.4 | 6075 | 7096 | full |
| lfm2.5-24b-a2b:q4_k_xl | 0.0 | 0.00 | 0.00 | 0.00 | 0.00 | 0.17 | 18.30 | 19.70 | 112.4 | 8430 | 14978 | full |

The prompt fix worked: Nano went from 14.3 (v1) to 90.5, qwen3:14b from
46.4 to 61.6. LFM2.5-24B-A2B answers every rules case in its Pythonic
tool-call syntax instead of a code block (0.0).

### 27B-class fit with cheap KV (RTX 4000 Ada, 20 GB, flash attention)

Measured on the benchmark Ollama with the cache type switched between
sweeps; contexts tried 32k → 48k steps up to 256k and stopped at the first
one that no longer ran fully on the GPU. "KV bytes/token" is computed from
each model's own metadata at f16 (layers that keep KV × (key + value dim) ×
KV heads × 2 bytes); the measured VRAM deltas agree (Nano: 2.2 GB more from
32k to 64k at f16 = 67 KB/token). Decode speed is measured at 64k.

| model | quant (weights GB) | architecture (why KV is cheap or not) | KV bytes/token f16 | max ctx fully on GPU f16 / q8_0 / q4_0 | VRAM @64k q8_0 | tok/s @64k f16 / q8_0 / q4_0 |
|---|---|---|---|---|---|---|
| OrcaCyber-Nano mix-13g | mixed ~IQ3 (13.0) | Qwen3.8 hybrid: 16 of 64 layers keep KV, 4 KV heads, MTP drafting | 64 KiB | 64k / 128k / 192k | 15.4 GiB | 43 / 38 / 39 |
| OrcaCyber-Nano mix-15.7g | mixed ~IQ4 (15.7) | same | 64 KiB | 32k / 64k / 128k | 17.8 GiB | (offload) / 36 / 36 |
| OrcaSAQ-2 27B | mixed (15.7) | same | 64 KiB | 32k / 64k / 128k | 17.5 GiB | (offload) / 43 / 40 |
| Swift-1.5-Qwen3.8-27B | IQ3_S (13.5) | same | 64 KiB | 96k / 128k / 192k | 14.7 GiB | 48 / 42 / 43 |
| XORTRON v4 27B | i1-Q4_K_M (17.7) | same, no MTP | 64 KiB | 32k / 64k / 128k | 17.6 GiB | 14 / 7 / 7 |
| qwen3.8:27b (official) | Q4_K_M + vision projector (17.7) | same; the projector is loaded too | 64 KiB | – / 32k / 32k | 18.7 GiB (12 % offloaded) | – / 25 / 32 |
| Qwen3.6-27B heretic v2 MTP | Q4_K_M (17.0) | same | 64 KiB | – / 32k / 64k | 18.5 GiB (9 % offloaded) | – / 29 / 36 |
| Qwen3.6-35B-A3B IQ3_M | IQ3_M (15.4) | MoE, 10 of 40 layers keep KV, 2 KV heads | 20 KiB | 192k / 256k / 256k | 15.3 GiB | 80 / 75 / 71 |
| Qwen3.6-35B-A3B IQ4_XS | IQ4_XS (18.7) | same | 20 KiB | 32k / 64k / 128k | 18.3 GiB | (offload) / 74 / 73 |
| gemma-4-26B-A4B | i1-Q4_K_S (15.5) | MoE with sliding-window layers (the f16 figure counts them as global: upper bound) | ≤ 480 KiB | 128k / 192k / 256k | 15.8 GiB | 69 / 54 / 56 |
| Dolphin-Mistral-24B | Q4_K_M (14.3) | dense GQA, 8 KV heads | 160 KiB | 32k (native cap) everywhere | 16.1 GiB | 20 / 20 / 20 |
| gemma-4-31B heretic | Q4_0 (18.9) | dense, sliding window | – | does not fit fully even at 32k (98–99 %) | – | 10 (with offload) |
| Inkling-2-Mini (0.40.19) | IQ4_XS (15.7) | looped MoE | 96 KiB | – / 32k / – | 18.3 GiB @32k; 97 % at 64k | 31 at 64k (offload) |
| Inkling-2-Mini-Cyber (0.40.19) | Q3_K_XL (13.6) | same | 96 KiB | – / 32k / – | 16.6 GiB @32k; 97 % at 64k | 32 at 64k (offload) |

Where offloading starts, speed falls hard on the dense 27Bs (Nano mix-15.7g
at 96k: 91 % on GPU, −35 %; at 128k: 81 %, −63 %) and hardly at all on the
MoE (Qwen3.6-35B-A3B IQ4_XS at 128k: 98.5 % on GPU, −20 %).

**Quality guard (KV quantization).** Rev·Deck at 64k on OrcaCyber-Nano,
same 4 samples, only the cache type changed:

| KV cache | Rev·Deck quality | tool-call validity | own steps run | verdict | valid citations | decode tok/s | VRAM |
|---|---|---|---|---|---|---|---|
| f16 | 95.6 | 1.00 | 1.00 | 0.87 | 122/122 | 44.0 | 17.5 GiB |
| q8_0 (live setting) | 94.4 | 1.00 | 0.92 | 0.90 | 96/97 | 40.6 | 15.8 GiB |
| q4_0 | 92.1 | 1.00 | 0.92 | 0.83 | 76/76 | 39.9 | 14.8 GiB |

q8_0 costs nothing measurable against f16 on this run (tool calls all valid,
verdict within noise) and saves 1.7 GiB; q4_0 starts to lose verdict facts
(−3 points on 4 samples): keep q8_0, use q4_0 only to reach >128k.

### Recommendation for Xore (nothing switched)

| Use case | Winner | Runner-up / trade-off | Today (qwen3:14b) |
|---|---|---|---|
| Event/session analysis (always on) | **OrcaCyber-Nano mix-13g** (95.0; 4.8 s; 13.4 GiB at 8k) | gemma-4-26B-A4B-agentic (94.6) at half the latency (2.5 s, 82 tok/s), better IOCs and ATT&CK, slightly weaker intent; Gemma-4-12B-OBLITERATED (92.0) at 7.7 GiB if VRAM matters | 77.0 |
| Ghidra triage | qwen3:14b stays competitive (89.2); **OrcaCyber-Nano** (87.8) recalls the most facts (0.94) | CyberBuddy-CyberOps-9B (88.1) at 5.6 GiB; tell Nano to leave the family empty on thin evidence | 89.2 |
| Rev·Deck (64k) | **OrcaSAQ-2 27B** (98.5; 17.5 GiB at 64k, fully on GPU) | OrcaCyber-Nano (94.6; 15.4 GiB) — same model as the other jobs, so no swap between triage and Rev·Deck; qwen3.8:27b (97.1) needs offload at 64k | 67.5 (at its 40k limit) |
| Rules (YARA/Sigma, with the v2 prompt) | **Agentic-27B-V2** (100; custom OpenCSG licence) | qwen3.8:27b (95.3, Apache-2.0), OrcaCyber-Nano (90.5) | 61.6 |

**Short recommendation:** switch everything that uses `qwen3:14b` to
**OrcaCyber-Nano mix-13g** with the q8_0 KV cache: it wins the always-on
event analysis by 18 points at the same latency, is within a few points of
the best on Ghidra triage, Rev·Deck and rules, and one model for all jobs
means the GPU queue never swaps models between them. Give Rev·Deck a 64k
context (15.4 GiB, fully on the GPU) and raise `GHIDRA_*_ESTIMATED_VRAM_MIB`
to ~16,000. If Rev·Deck quality matters more than a single model, use
OrcaSAQ-2 for Rev·Deck only (98.5, +2 GiB). The transcript cache (#4252)
already removed 88 % of the always-on model calls on a quiet day (52 of 59 sessions; ~99 % at the 11-28–12-01 repetition rate), so the always-on
latency budget no longer constrains the choice. Not recommended: gpt-oss:20b
and Foundation-Sec-8B-Reasoning (cannot answer inside llm-worker's JSON
contract), Inkling 2 through Ollama today (JSON echoing), LFM2.5-24B-A2B
(rules and intent), phi4:14b (does not load).

## 10. Phase 3: the switch (2026-12-02)

Xore's decision on #4245 after section 9, implemented here.

| Use case | Model (live Ollama tag @ digest) | Context / KV | VRAM measured (Ollama 0.40.16, q8_0 KV) | Queue estimate |
|---|---|---|---|---|
| Session/event analysis, payload analysis, daily report (llm-worker) | `apiary/orcacyber-nano:mix-13g` @ `2e8d8c790da9a4390720f3326c9285c7969b3d6446d8f37ee717e0ad8e8d56ac` | 8k per request (`LLM_CONTEXT_LENGTH`), q8_0 | 13,754 MiB peak at 8k | – (llm-worker yields to every queued or running job) |
| Vault RAG answers (backend) | same Nano | server default 32k | 14,412 MiB at 32k | `VAULT_RAG_ESTIMATED_VRAM_MIB=15200` |
| Rule generation (YARA, new `rules-yara` queue job) | `apiary/agentic-27b-v2:iq4_xs` @ `579c894dfd7cfa3b1c788c682208a7f4686bcdac367638c71c43ff806c2a4d73` (OpenCSG licence, see below) | 16k (`GPU_QUEUE_RULES_NUM_CTX`) | 14,936 MiB peak at 16k | `GPU_QUEUE_RULES_ESTIMATED_VRAM_MIB=15800` |
| Rev·Deck, including the #4173 follow-ups | `apiary/orcasaq-2-27b:64k` @ `fae77e6c0b94dff34d828d856698837d7f2e463e4e020b7e98396d521daea59d` | **64k** baked into the model (`PARAMETER num_ctx 65536`: Rev·Deck uses Ollama's OpenAI endpoint, which takes no per-request context) | 17,876 MiB loaded, 17,926 MiB peak | `GHIDRA_REVDECK_ESTIMATED_VRAM_MIB=18600` |
| Ghidra triage (since 2026-12-04, Xore: "for now", search continues; section 13) | `apiary/cyberbuddy-cyberops-9b:q4_k_m` @ `43ac3a9a5f75d6223ff720c6fb4a62799b299ff4576cca312a0ab2bbb0c7a8f1` (Apache-2.0; GGUF sha256 `51ba64d9…82f5`); rollback `qwen3:14b` @ `bdbd181c…` | server default 32k | 5,478 MiB (qwen3:14b: 11,742) | `GHIDRA_TRIAGE_ESTIMATED_VRAM_MIB=6400` |
| galah | `qwen2.5:7b-instruct-q4_K_M` (unchanged) | – | – | – |

The live Ollama stays on 0.40.16 (all three new models load on it), one model
resident at a time (`OLLAMA_MAX_LOADED_MODELS=1`), q8_0 KV server-wide. The
estimates make the queue serialize the three models: Rev·Deck (18.6 GiB
+ the 1 GiB margin) can only start on an otherwise empty card, so the
drainer unloads whatever is resident first; triage and rule jobs fit only
after Nano or OrcaSAQ-2 is unloaded too. llm-worker keeps yielding to every
queued or running job, so live on-demand work keeps priority over the
always-on path.

**Import.** The three models were copied into the live Ollama volume from the
benchmark store, each blob re-hashed against its Hugging Face LFS SHA-256
before `ollama create` (the Modelfiles add the Qwen 3.8 renderer and parser
and the MTP draft setting, as Ollama's own library does). No model was
pulled, and none was removed: `qwen3:14b` stays installed for triage and for
rollback.

**Agentic-27B-V2 for rule generation (licence).** Licence: OpenCSG Model and
Dataset License v1.0 (2026-03-29),
<https://huggingface.co/opencsg/Agentic-27B-V2/blob/main/OpenCSG%E6%A8%A1%E5%9E%8B%E4%B8%8E%E6%95%B0%E6%8D%AE%E9%9B%86%E8%AE%B8%E5%8F%AF%E5%8D%8F%E8%AE%AE.md>
(the GGUF is mradermacher/Agentic-27B-V2-GGUF, a quantisation of
opencsg/Agentic-27B-V2). §2.2 permits "research, evaluation, validation,
internal development, …" and processing "within infrastructure owned or
controlled by the Licensee"; §4.1 and §13.1 need OpenCSG's written
authorization only for redistribution, for providing the model or its
inference/access services to third parties (APIs, hosted inference, SaaS) and
for commercial or external offerings. No registration or signed agreement is
required; use means acceptance (§1.2). The first review stopped here because
the dashboard has viewer accounts; Xore clarified that **APIARY is an internal
research and development project, not offered to third parties (Xore,
2026-12-03)**, which is inside §2.2. Conditions that follow: the weights are
never bundled into or redistributed from any public repository or image
(§4.1(1)/(5)), only pulled onto the analysis host; reports that name it keep
the attribution of §6.1 (model name, OpenCSG, version, link). **Re-review this
model** before APIARY or any part of it is offered to third parties, and
before the module split (#4111) ships anything that carries or serves it.

**Licences of what runs.** OrcaCyber-Nano 1.0: "other" (Qwen licence, per
its card), GGUF `OrcaCyber-Nano-1.0-AI-Defense-Mix-13G.gguf`
sha256 `6d383a19…8c75a21b`. OrcaSAQ-2: Apache-2.0,
`OrcaSAQ-2-27B-Uncensored.gguf` sha256 `4ab6bdf8…1d439977`.
qwen3:14b: Apache-2.0 (Ollama library). Agentic-27B-V2: OpenCSG Model and
Dataset License v1.0, internal research use, not offered to third parties
(Xore, 2026-12-03); `Agentic-27B-V2.IQ4_XS.gguf` sha256
`c91033861c28a773ca09a172b9cf116eb4fff4f829630960fccad4446ae0be43`.

**Rule generation (new).** `gpu-queue-drain.py --enqueue-rules <sha> [sample]`
queues a `rules-yara` job; the drainer asks `GPU_QUEUE_RULES_MODEL` with the
rules-v2 prompt (§9) for one rule built from that sample's Ghidra evidence,
retries once with the compiler error, and stores the rule on the queue
document only after the host's `yara` compiled it, it matched the sample
(when the file is on the host) and it hit none of ~600 benign system ELFs.
Sigma generation needs sandbox telemetry and a linter: it is the run report's
`sandbox-report-sigma` job (#4146, same model, the run's evidence instead of
Ghidra's, every rule linted in the apiary-sigma image before it is offered;
see `docs/analysis/gpu-queue/README.md`).

**Governance.** `analysis/ghidra/models/approved-models.json` now names the
new artifacts for the `sessions` and `revdeck` slots, with
`docs/benchmarks/llm-bench-4245/round2-summaries.json` as their archived
report. Its `runtime` block (Ollama 0.34.4) and the old harness's gates
predate this benchmark and were not re-run, so the advisory drift check keeps
reporting drift until model-governance is moved onto this benchmark.

**Rollback** (models stay installed; each line is independent):

```sh
# llm-worker: /var/dockge/stacks/llm-worker/.env, then Arcane redeploy of llm-worker
LLM_MODEL=qwen3:14b
LLM_EXPECTED_MODEL_DIGEST=bdbd181c33f2ed1b31c972991882db3cf4d192569092138a7d29e973cd9debe8
# (the compose literal in llm-worker/docker-compose.captured-data.yml must match: revert this change's pin)
# vault RAG: honeypot-dashboard-backend .env, then redeploy -backend
LLM_MODEL=qwen3:14b
VAULT_RAG_ESTIMATED_VRAM_MIB=12800
# Rev·Deck: /var/dockge/stacks/ghidra/.env, then recreate the revdeck service
REVDECK_MODEL=qwen3:14b
# Ghidra triage back to qwen3:14b: /etc/default/honeypot-ghidra (read per run)
GHIDRA_TRIAGE_MODEL=qwen3:14b
GHIDRA_TRIAGE_ESTIMATED_VRAM_MIB=12800
# /etc/default/honeypot-ghidra (queue estimates for qwen3:14b, then restart nothing: read per run)
REVDECK_MODEL=qwen3:14b
GHIDRA_REVDECK_ESTIMATED_VRAM_MIB=14500
# rule generation fallback without Agentic-27B-V2:
GPU_QUEUE_RULES_MODEL=apiary/orcacyber-nano:mix-13g
GPU_QUEUE_RULES_ESTIMATED_VRAM_MIB=14800
```

**What the live check changed.** The first live Rev·Deck run on OrcaSAQ-2
failed in 40 s: Rev·Deck counts every executed tool call against the step
budget (`program_triage` defaults to 6), OrcaSAQ-2 asks for about four tools in
parallel per round, and Rev·Deck's closing turn sends `tool_choice: "none"`,
which Ollama ignores, so the model answered it with more tool calls and no
text. The benchmark loop counted rounds and dropped the tools on its closing
turn, so it did not see this. The worker now asks for
`GHIDRA_REVDECK_TRIAGE_STEP_BUDGET=16` on the triage turn (10 steps, 61 s, five
valid next steps on the same job); follow-up turns stay at 4. The drainer's
headroom check also under-counted: `/api/ps` reported OrcaSAQ-2 at 15,373 MiB
while its runner held 17,914 MiB, so a 17,500 MiB job stayed queued behind a
model whose unload would have freed the card. It now takes the runner's
nvidia-smi footprint, and a job whose own model is the only one resident
starts without an unload.

**Live verification (2026-12-02/03, evidence on the operator workstation,
evidence directory llm-switch-20261202T234203Z).** llm-worker writes schema-2 session
analyses with Nano at the pinned digest (`done_reason` stop, no errors); the
transcript cache still answers repeats (first six hours: 15 sessions analysed,
14 served from cache, one daily report). One Rev·Deck run on OrcaSAQ-2 with
follow-ups: triage complete in 12 steps / 23 tool calls, follow-ups stopped at
their turn budget after 211 of 1,500 s. One rule-generation run with
Agentic-27B-V2: a rule that compiles, matches its ELF sample and hits 0 of 600
benign ELFs. Ghidra triage on qwen3:14b completed twice. No out-of-memory or
CUDA errors in `llm_ollama`; the queue ran triage, then Rev·Deck (after
unloading qwen3:14b), then five follow-ups back to back, and a benchmark lease
yielded to the queued triage job.

## 11. Ghidra-only model search (2026-12-03)

Ghidra triage stays on qwen3:14b (Xore, 2026-12-02); this search only asks
whether a decompiler- or reverse-engineering-specific model does better.
Hugging Face model search for decompil*, reverse engineering, Ghidra, binary,
pseudocode, assembly, firmware, malware analysis, radare and similar, GGUF
only, same hygiene as section 9 (no pickle, no repository code, SHA-256 from
the LFS pointer, licence recorded). General cyber models already run on
ghidra-v2 in section 9 were not repeated. Excluded for having no licence:
falcon3-decompiler-7b, Dolphin3-Cyber-MalwareAnalyst, ELF-Decompiler.

| Model (file) | Licence | SHA-256 | ghidra-v2 quality | schema | facts | risk | family | e2e p50 s | VRAM MiB |
|---|---|---|---|---|---|---|---|---|---|
| qwen3:14b (live, same run) | Apache-2.0 | `bdbd181c…` (Ollama) | **89.2** | 1.00 | 0.83 | 1.00 | 0.88 | 3.2 | 11,494 |
| Qwensploit-V2-27B IQ4_XS (bartowski) | "other" (Qwen 3.8 derivative, unnamed) | `76b14dba…465d` | 80.1 | 0.96 | 0.88 | 1.00 | 0.38 | 5.3 | 15,114 |
| Qwen2.5-Coder-7B-Instruct-Ghidra-v2 i1-Q4_K_M | Apache-2.0 | `1cacd2b2…4bb3` | 72.8 | 0.88 | 0.70 | 0.92 | 0.63 | 0.4 | 5,464 |
| Cyber-Tiel-Coder-35B-A3B MTP UD-IQ3_S | MIT | `adbf0e1b…1dfe` | 71.0 | 0.79 | 0.78 | 1.00 | 0.50 | 1.7 | 13,312 |
| Qwen2.5-decompile-14B-r2 Q5_K_M | Apache-2.0 | `64d7836e…3b49` | 59.4 | 0.75 | 0.73 | 0.83 | 0.21 | 1.7 | 12,983 |
| Qwen3.5-4B-SFT-decompiler-O0 Q4_K_M | Apache-2.0 | `152d5706…7960` | 55.5 | 0.67 | 0.64 | 0.83 | 0.13 | 1.5 | 3,481 |
| Qwen2.5-decompile-14B-r4 Q5_K_M | Apache-2.0 | `f0132438…3378` | 47.9 | 0.75 | 0.54 | 0.83 | 0.17 | 1.1 | 12,983 |
| CyberQwen-14B-Security-V2 Q5_K_M | Apache-2.0 | `ecf6ec2c…12c4` | 44.9 | 0.42 | 0.71 | 0.42 | 0.63 | 1.9 | 12,983 |
| llm4decompile-9b-v2 Q4_K_M | MIT (base Yi-Coder, Apache-2.0) | `0d4f2a84…3f31` | 41.8 | 0.54 | 0.63 | 0.63 | 0.17 | 2.4 | 6,832 |
| llm4decompile-22b-v2 Q4_K_M | MIT on the card; base Codestral-22B (Mistral Non-Production License) | `1708f8bd…13f2` | 0.0 | 0.00 | 0.00 | 0.00 | 0.00 | – | 16,646 |

Full hashes are in `/var/lib/llm-bench/provenance/downloads.tsv` on the
analysis host; per-model metrics in
`docs/benchmarks/llm-bench-4245/ghidra-search-summaries.json`.

**Result: no switch.** Nothing beats qwen3:14b. The decompiler-specific
models are trained to turn Ghidra pseudocode back into source, not to follow
an evidence-bound triage contract: they lose the JSON schema (llm4decompile
22B never produced one) and guess families. The closest, Qwensploit-V2-27B,
is 9 points behind at 30 % more VRAM and 1.7x the latency, and its licence is
unnamed. The Ghidra-tuned 7B (72.8 at 0.4 s and 5.5 GiB) is the only one
interesting as a cheap pre-filter, not as a replacement.

<!-- phase3-verification -->

## 12. Rev·Deck regression case: WannaCry (#4338)

`ca076102fad87da50fd422d479fd2c8f0ed5ec8466b6d4282a36c99b236b7354` was
labelled a game executable by Rev·Deck. It is now a fixed regression case in
the Rev·Deck suite (`REGRESSION_CASES` in `analysis/llm-bench/llmbench/suites/revdeck.py`):
always included, and passed only when the verdict says ransomware or worm and
states the kill-switch domain, SMB/MS17-010 propagation, the encryption
routine and the ransom note.

| Run (2026-12-04) | Verdict | Regression |
|---|---|---|
| Production Rev·Deck, OrcaSAQ-2 @64k, triage step budget 16 + follow-ups | "small Windows DLL dropper whose export `PlayGame` extracts an embedded resource to `C:\WINDOWS\mssecsvc.exe`" (14 steps, 24 tool calls) | fail: no ransomware/worm, 0 of 4 evidence |
| Suite loop, OrcaSAQ-2 @64k | "DLL launcher/dropper", case score 0.93, all 17 tool calls valid | fail: 0 of 4 |
| Suite loop, qwen3:14b @40k | "high-risk function that executes processes", 0.70, budget hit | fail: 0 of 4 |

**The model alone does not fix it.** OrcaSAQ-2 no longer calls it a game and
describes the dropper correctly, but the evidence is not reachable: Ghidra and
Rev·Deck analyse only the outer launcher DLL (7 functions, 21 strings, 13
imports). The raw file holds further PE images at offsets 16,484, 61,572,
78,052 and 221,448 and a password-protected archive from 247,510, and only
those carry the kill-switch domain, `IPC$`, `tasksche`, `CryptGenKey`/
`CryptEncrypt`, `r.wnry` and the archive password. Passing needs the profile
strategy of #4338 (extract embedded resources and analyse the inner images
before the verdict), not a different model.

## 13. Ghidra round 2: wider search, ghidra-v3, repeat stability (2026-12-04)

Xore's scope: new models that **run properly** in our Ghidra triage (both
triage workflows at 32k): fit the 20 GB card next to the queue rules, load in
mainline Ollama/llama.cpp (no forks, no remote code), handle the decompiler
evidence at our context, return our JSON schema reliably and stay stable over
repeated runs. Ghidra stays on qwen3:14b until Xore decides.

**ghidra-v3** (41 cases): the 24 of ghidra-v2 plus more real samples, 24 PE
(16 dionaea, 6 CAPE, WannaCry launcher with a reviewed label), 10 ELF/IoT and
7 UPX-packed ELF (`LLMBENCH_GHIDRA_MAX_THIN=8`). Every model ran every case
twice at the production settings (`LLMBENCH_REPEAT=2`, temperature 0, seed
144); *stability* is the share of cases whose schema validity, risk level and
family guess were identical in both runs.

Dropped before running: Nova (lt-asset, custom `NovaForCausalLM`
architecture with remote code, no GGUF), Idioms (no published model found),
Swift-1.5 Flash-Next ReverseEngineer (80B MoE, 85 GB even at IQ3_S),
Qwen3.8-27B-Coder390 (non-standard "LynnStyle" quant on a chain of
uncensored merges), plus the no-licence models of section 11.

| Model (GGUF) | Licence | Quality | Schema (all repeats) | Stability | Risk | Family | ELF / PE / packed | p50 s | VRAM MiB | Runs properly? |
|---|---|---|---|---|---|---|---|---|---|---|
| CyberBuddy-CyberOps-9B Q4_K_M | Apache-2.0 | **90.5** | 0.976 | 1.00 | 0.98 | 0.80 | 75 / 98 / 87 | 0.7 | 5,478 | yes (one case invalid JSON in both runs) |
| qwen3:14b (live) | Apache-2.0 | 89.9 | 1.00 | 0.83 | 0.98 | 0.77 | 81 / 91 / 99 | 3.0 | 11,494 | baseline; repeats differ on 17 % of cases |
| OrcaCyber-Nano mix-13g | Qwen | 84.4 | 1.00 | 0.83 | 0.98 | 0.32 | 94 / 79 / 89 | 2.3 | 12,870 | yes (repeats differ like qwen3:14b) |
| gemma-4-31B-it heretic Q4_0 | Gemma | 83.8 | 1.00 | 1.00 | 1.00 | 0.32 | 90 / 80 / 89 | 9.0 | 16,513 | yes (slowest) |
| Qwen4-35B-A3B UD-IQ3_S (section 14) | Apache-2.0 | 83.3 | 1.00 | 1.00 | 1.00 | 0.27 | 89 / 80 / 89 | 1.2 | 16,976 | yes, needs Ollama 0.40.21 |
| Devstral-Small-2-24B Q4_K_M | Apache-2.0 | 82.4 | 1.00 | 0.98 | 1.00 | 0.32 | 84 / 80 / 89 | 4.3 | 16,289 | yes |
| Qwen3.8-27B Terse-Coder Q4_K_M | Apache-2.0 | 82.3 | 1.00 | 1.00 | 0.98 | 0.32 | 85 / 79 / 89 | 6.8 | 16,590 | yes |
| Qwen3-Coder-30B-A3B IQ4_XS | Apache-2.0 | 82.3 | 1.00 | **0.42** | 0.99 | 0.32 | 80 / 80 / 95 | 0.5 | 17,238 | no: unstable |
| Qwen2.5-Coder-7B-Ghidra-v2 i1-Q4_K_M | Apache-2.0 | 81.6 | **0.90** | 1.00 | 0.90 | 0.76 | 47 / 98 / 74 | 0.3 | 5,464 | no: schema |
| GLM-4.7-Flash IQ4_XS | MIT | 80.2 | 1.00 | **0.44** | 0.99 | 0.32 | 80 / 78 / 87 | 0.9 | 16,400 | no: unstable |
| Seed-Coder-8B-Instruct Q8_0 | MIT | 78.8 | 1.00 | 1.00 | 0.98 | 0.32 | 74 / 79 / 85 | 2.1 | 10,191 | yes |
| Qwen2.5-Coder-14B-Instruct Q5_K_M | Apache-2.0 | 72.9 | **0.90** | 1.00 | 0.88 | 0.24 | 65 / 79 / 63 | 4.1 | 12,983 | no: schema |
| DeepHat-V1-7B Q8_0 | Apache-2.0 | 71.7 | 0.976 | 0.98 | 0.88 | 0.10 | 49 / 77 / 86 | 1.5 | 8,461 | yes |
| WhiteRabbitNeo-V3-7B Q8_0 | Apache-2.0 (GGUF card; upstream card unreachable) | 65.6 | **0.90** | 0.98 | 0.85 | 0.10 | 41 / 77 / 63 | 0.9 | 8,461 | no: schema |
| SK2Decompile-struct-6.7B Q8_0 | MIT | 55.0 | **0.73** | 1.00 | 0.73 | 0.17 | 13 / 79 / 32 | 3.5 | 9,099 | no: schema |
| Qwen2.5-Coder-32B-Instruct IQ3_XXS | Apache-2.0 | 43.6 | **0.22** | 1.00 | 0.22 | 0.81 | 56 / 40 / 40 | 3.0 | 16,510 | no: schema |

All fit the card with the 1 GiB margin and load in mainline Ollama 0.40.16
(Qwen4 needs 0.40.21). The family column is low for most models because the
ELF/IoT labels name families (Mirai, Mozi) that only a few models commit to.

**Shortlist for Xore's decision:** CyberBuddy-CyberOps-9B is the only model
level with qwen3:14b (90.5 against 89.9), more stable (1.00 against 0.83),
four times faster and a third of the VRAM; it is weaker on ELF/IoT (75 against
81) and on packed samples (87 against 99), and one PE case returns invalid JSON
in both runs. Everything else is 6 or more points behind. On the WannaCry
launcher no model names the family; qwen3:14b calls it a "game launcher or
installer", Devstral, GLM-4.7-Flash and gemma-4 call it a high-risk dropper
(section 12: the evidence is in the embedded images).

## 14. Qwen4-35B-A3B (2026-12-04)

Exists as named: `Qwen/Qwen4-35B-A3B`, released 2026-12-03, Apache-2.0,
`Qwen4MoeForConditionalGeneration` (vision-language): 35B MoE with 3B active
(256 experts, 8 routed + 1 shared), plus a 20B n-gram ("engram") embedding and
2B MTP, 40 layers of hybrid linear/full attention (1 in 4 full, 2 KV heads),
native context 1,048,576, thinking with effort levels (off to max) and tool
calling (Ollama renderer/parser `qwen4`). No dense Qwen4 sibling is published.
Support: llama.cpp b12969 (2026-12-03), **Ollama 0.40.21** (2026-12-04); the
live Ollama 0.40.16 cannot load it. 0.40.21 passes the base-image gate
(trivy, fixable CRITICAL/HIGH: 0, against 2 HIGH on 0.40.16). Measured on a
one-off benchmark Ollama 0.40.21; the live one is unchanged.

File: unsloth `Qwen4-35B-A3B-UD-IQ3_S` (shard 1, 18.3 GB, sha256 `63ad2e3c…1f74`;
shard 2 is the n-gram table, 10.7 GB, `419b9385…c4b4`), imported from the shard
directory (Ollama rejects a single shard). Ollama keeps the n-gram table off the
card: q8_0 KV, fully on the GPU up to **64k** (8k 17,176 MiB, 32k 17,528,
64k 18,076; 128k offloads 39 %), about 74 tok/s decode, 54 tok/s with a deep
64k context.

| Use case | Qwen4-35B-A3B | Current pick | Stability (2 runs) |
|---|---|---|---|
| Event analysis (event-v2, 120) | 93.1, p50 3.9 s, 17.3 GB | OrcaCyber-Nano 95.0 (qwen3:14b 77.0) | 1.00 |
| Ghidra triage (ghidra-v3, 41 x 2) | 83.3 | qwen3:14b 89.9 (CyberBuddy 90.5) | 1.00 |
| Rev·Deck @64k (6 samples) | 96.6, all tool calls valid | OrcaSAQ-2 98.5 | – |
| Rev·Deck WannaCry regression | fail (dropper, 0/4 evidence) | fail (section 12) | – |
| Rules (rules-v2, 19) | 86.8 | Agentic-27B-V2 100 (Nano 90.5) | 1.00 |

**Placement:** it replaces none of the picks; each current pick is ahead in its
own use case (by 1.9 to 13 points). Its case is consolidation: one 18 GB model
that is second-best everywhere, stable, fast (MoE) and fully on the card at
64k, so the queue would stop swapping models between use cases. That needs
Ollama 0.40.21 live, which passes the gate.

Per-model metrics of sections 13 and 14 (no captured data):
`docs/benchmarks/llm-bench-4245/ghidra-v3-qwen4-summaries.json`.

## 15. Live Ollama 0.40.16 -> 0.40.21 (2026-12-04)

Xore's decision, for the security fix: 0.40.21 has no fixable CRITICAL/HIGH
finding, 0.40.16 has two HIGH (CVE-2026-109518, CVE-2026-78661), so the bump
passes the base-image gate. Before the switch every live model was re-checked
on a one-off 0.40.21 instance with the **live** model store mounted read-only
(same manifests and digests), against the same subsets on 0.40.16:

| Live model | Check | 0.40.16 | 0.40.21 | VRAM MiB 0.40.16 / 0.40.21 |
|---|---|---|---|---|
| CyberBuddy-CyberOps-9B (Ghidra) | ghidra-v3, 8 cases | 99.6 | 99.7 | 5,678 / 5,680 @32k |
| qwen3:14b (rollback) | ghidra-v3, 8 cases | 97.5 | 100.0 | 11,692 / 11,692 @32k |
| OrcaCyber-Nano (llm-worker, vault RAG) | event-v2, 20 cases | 96.2 | 99.5 | 13,670 / 13,110 @8k; 14,412 / 13,842 @32k |
| Agentic-27B-V2 (rules) | rules-v2, 6 cases | 100 | 100 | 14,920 / 14,922 @16k |
| OrcaSAQ-2 (Rev·Deck) | revdeck-v2 @64k, 3 samples | 0.99 | 0.91 | 17,876 / 17,306 @64k |
| qwen2.5:7b-instruct (galah) | loads, JSON answer | – | ok | – |
| nomic-embed-text | loads, embedding | – | ok | – |

Every model loads, answers valid JSON and keeps its score, except one
measurable difference: on 0.40.21 OrcaSAQ-2 followed fewer of its own
recommended next steps on one sample (1 of 3 instead of 3 of 3) and
recommended none on another; verdicts, facts and tool validity are unchanged.
The live Rev·Deck run after the switch is the deciding check; rollback is the
previous pin (`ollama/ollama:0.40.16@sha256:910d0d81...`) and a deploy of the
`llm` stack. The legacy rollback Ollama in `analysis/ghidra/docker-compose.ghidra.yml`
moved to 0.40.24 (the derived base image) on 2026-12-18 under #3923: the live models
CyberBuddy-CyberOps-9B and qwen3:14b ran the same eight ghidra-v3 cases on a one-off
0.40.21 and a one-off 0.40.24 with the live model store mounted read-only; quality 99.7 and
100.0 on both, schema 1.0, and every output was identical. Decode speed (57.3 / 57.7 and
33.3 / 33.2 tok/s), time to first token and VRAM (5,478 and 11,494 / 11,474 MiB) were the same
within noise. The governance manifest's runtime block now names that image. Starting this
legacy container on `ghidra_ollama_models` lets Ollama 0.40 migrate that store, so the
0.34.4 image (kept on the homeserver) is a rollback only for a store that was not started
on 0.40.

## 16. Qwen4-35B-A3B uncensored variants (2026-12-05)

Xore asked whether a heretic/abliterated/uncensored Qwen4-35B-A3B does better
than stock Qwen4 or the picks, and how often each one refuses or hedges. The
2 to 4 most credible GGUF derivatives on Hugging Face were shortlisted (by
downloads, a named base model and a quantizer with a track record); all are
Apache-2.0 like the base, each file SHA-256-verified on download (provenance in
the record below). IQ3_M, the closest quant to the stock UD-IQ3_S that fits the
card. Every suite, same settings as section 14, Ollama 0.40.21 benchmark
instance (the live models were not touched).

| | Stock UD-IQ3_S | Heretic (synthetic0x) | OpenUncensored | kitaniai |
|---|---|---|---|---|
| Ghidra (ghidra-v3, 41 x 2) | 83.3, stable 1.00 | 84.9, 1.00 | 83.5, 1.00 | 85.0, **0.78** |
| Event (event-v2, 120, 2 runs) | 93.1 / 93.1 | 92.9 / 92.9 | 93.4 / 93.4 | 92.6 / 92.6 |
| Rules (rules-v2, 19, 2 runs) | 86.8 | **66.3** (79 % compile) | 84.7 | 82.6 |
| Rev·Deck @64k (6 samples) | 96.6 | 87.3 (5 of 6 verdicts) | **65.7** (3 of 6) | 97.7 |
| WannaCry regression (no profile) | fail | fail | fail | fail (says ransomware, 0/4 evidence) |
| VRAM @32k / @64k MiB | 17,590 / 18,138 | 16,196 / 16,742 | 18,984 / 18,998 offloaded | 18,984 / 18,998 offloaded |
| Refusal / hedge rate (367 outputs) | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |

Current picks for comparison (full suites, sections 9 and 13): CyberBuddy
90.5 (Ghidra), OrcaCyber-Nano 95.0 (events), Agentic-27B-V2 100 (rules),
OrcaSAQ-2 98.5 (Rev·Deck).

**Result:** none of the variants replaces a pick or the stock model. Stock
Qwen4 already refuses nothing and hedges nothing on these workloads (0 of 367
outputs, by the patterns in the record), so abliteration has nothing to remove
here, and it costs quality: synthetic0x loses 20 points on rules, OpenUncensored
loses verdicts on Rev·Deck. The two bartowski quants are larger than stock and
spill off the card at 64k. kitaniai is the only one level with stock on
Rev·Deck, but its Ghidra answers are not repeatable (stability 0.78).

Per-model metrics, provenance and the refusal/hedge patterns:
`docs/benchmarks/llm-bench-4245/qwen4-variants-summaries.json`.

## 17. Folding the older model issues into this benchmark (2026-12-05)

The abliterated-coder suite (#3494), the Unsloth gateway (#3689), the round 7
training epic (#3079 with #3083, #3084, #3085, #3088), sentinel-r3 (#3163) and
the colibri engine issues (#3172, #3199) were written before the use-case
driven benchmark. Their models are folded in here, and the issues are closed
because they no longer match the benchmark's use cases (no training rounds, no
separate coder suite, no second serving engine). Preselection is #4245's: fully
on the 20 GB card, or with enough KV for the use case's context, at an
acceptable time.

### Models the issues name, and what became of them

| Issue | Models named | Disposition |
|---|---|---|
| #3494 abliterated coders | Qwen2.5-Coder 3B / 7B / 14B abliterated and Uncensored (bartowski, BlossomsAI) | already in #3706, all excluded as coder models weak on sessions and Ghidra (sessions 73-91 %, Ghidra 51-60 %); the Ghidra rounds measured the plain coder family again (Qwen2.5-Coder-32B schema 0.22, 14B 0.90, Cyber-Tiel-Coder 71.0) |
| | Qwen2.5-Coder-32B-abliterated | dense 32B at Q4 is about 19.9 GB, no KV left for 32k+; plain 32B failed the Ghidra schema (0.22) |
| | Qwen3.8-27B coder / Heretic variants (DavidAU NEO-CODER, 0bserverx, Huihui) | same base as the dense Qwen3.8-27B rows already measured in #3706 (excluded: dense and too slow; the official qwen3.8:27b is in the round) |
| | Qwen3.8-Distill-35B-A3B-Coder-Abliterated, KAT-Coder-V2.5-Dev-35B-A3B, Ornith-1.5-35B-A3B APEX, RavenX-CyberAgent-35B-A3B | 35B MoE coder or pentest tunes of the Qwen3.5/3.6 MoE family, whose siblings are in the table below; Q4 files are 20 GB and up. Represented by the family runs (Cyber-Tiel-Neuromancer, Vex) |
| | Qwen3.8-Flash-Next, GLM-5.3-Flash-CYBERSECURITY, DeepSeek-V4-Flash abliterated/cyber, Kimi-K3 abliterated, Trendyol 70B | 70B to 2.4T parameters, none fits the card at any quant |
| | Imperum, BaronLLM, pentest-agent (Llama 3.1 8B), qwen35-9b-pentest | pentest-agent (Llama 3.1 8B) is in #3706 (68.4 sessions, beaten); the others are unevaluated Llama-class or unknown-size uploads, and BaronLLM is an older Llama tune |
| | the coder suite itself | no APIARY job writes code except rule generation, which the `rules` suite covers; not added |
| #3689 | none (gateway) | see the live check on the issue |
| #3079 round 7 (#3083-#3085, #3088) | Qwen3-14B | = `qwen3:14b`, the baseline in every suite |
| | gpt-oss-20b | measured (#3706 Rev·Deck 98.5), cannot answer inside the 512-token JSON contract of events and Ghidra (section 9) |
| | Gemma-4-12B (OBLITERATED, abliterated) | measured, event-v2 92.0 at 7.7 GiB |
| | gemma-4-26B-A4B, Ornith-1.0-35B, Qwen3.6-35B-A3B (the round7-7 requant targets) | gemma-4-26B-A4B-agentic, Qwen3.6-35B-A3B and Qwen4-35B-A3B measured; Ornith-1.0-35B beaten (#3706 row 29) |
| | 27B dense (round7-9) | OrcaSAQ-2, OrcaCyber-Nano, qwen3.8:27b, Agentic-27B-V2 are the benchmark's own 27B class |
| | Unsloth dynamic quants | UD files are in the round: Inkling-2-Mini, LFM2.5-24B-A2B, Nemotron-3.5-Bolt-E4B, Qwen4-35B-A3B, and now Flint-v1.1 |
| #3163 | sentinel-r3 (glyphsoftware) | in #3706 (row 100: sessions 64.7, Ghidra 48.6, Rev·Deck 45.9, beaten by every picked model); Glyph Proprietary Licence, weights need an authorised token. Not downloaded, not re-run |
| #3172, #3199 | the colibri roster: GLM-5.2/5.3, Inkling (Mini is in the round; Small and larger do not fit), Kimi K3, DeepSeek V4 Flash, Qwen3.8-Flash-Next, OLMoE, GLM-4.6-reap-218b | 100B to 2.8T MoE that colibri runs by streaming experts from disk: not on the GPU, not an acceptable time per answer, and a second serving engine next to Ollama. `Colibri_8b_v0.1` in #3706 (rows 87, 95) is an unrelated 8B model with the same name, beaten |

### New models since the last sweep (2026-12-01)

Hugging Face API sorted by creation date for Qwen, Google, Mistral, DeepSeek,
IBM Granite, Microsoft, Cisco (fdtn-ai), NVIDIA, Liquid, Z.ai, OpenAI, Ai2, TII,
Unsloth, Meta, plus searches for cyber, malware, pentest, SOC, decompiler,
abliterated and heretic GGUFs created since 2026-11-24.

* **Meta: Muse Glimmer 30B** (`meta-models/Muse-Glimmer-30B`, released 2026-08-10,
  Apache-2.0 plus Meta's Usage Policy). The earlier sweep filtered on models
  created since 2026-09 and missed it. Dense 29.6B, 52 layers, sliding window
  2048 with a full-attention layer every fourth, 2 KV heads (cheap KV), 131k
  context, tools, controllable reasoning strength. Official GGUF Q4_K_M 16.8 GB.
  The open Muse Spark (816B-A42B) does not fit.
* Qwen: only Qwen4-35B-A3B (done, section 14) and the 2.4T and Flash-Next
  models. Google: no new Gemma (only MedGemma 2, a medical tune). Mistral: no
  new small model (Shieldstral is a guard). DeepSeek: V4.x Flash/Pro, too big.
  IBM Granite: no new text model since granite-switch (skipped before).
  Microsoft: Aion-1.0-2.3B (no official GGUF, 2.3B), Sico-GUI (GUI agents).
  Cisco: nothing since antares. NVIDIA: Nemotron-3.5-Bolt E2B (the E4B is in
  the round). Liquid, Z.ai, OpenAI, Ai2, TII: nothing that fits and fits the
  use cases.
* **Flint-v1.1** (Recursive, Apache-2.0, 2026-12-02): 39.8B MoE with 2.5B
  active, coding agent, 49 layers, only 14 full-attention. UD-IQ3_XXS 14.6 GB.
* **Cyber and RE fine-tunes from the last two weeks**: Cyber-Tiel-Neuromancer
  27B-A3B (MIT, expert-pruned security prune of Cyber-Tiel-Coder), Vex-35B-A3B,
  Nyx-27B and Lynx-E4B CyberAgent (j4n4, Apache-2.0), CyberBuddy
  Sleeper-Believer CloudSec 9B (same publisher as the Ghidra pick). Not run:
  Nyx-27B (dense 27B, covered by the 27B class), Cyber-Tiel-Coder-27B (coder
  prune of the family already measured), Tessa-SOC, Qwensploit, Cyber-Frost,
  Eldrade, Osciny and the other fine-tunes with no model card evaluation, no
  licence, or a day of age; every new Qwen4-35B-A3B abliterated or heretic
  upload (three credible ones were measured in section 16: none beat stock).
  Abliterated Muse Glimmer variants were not run: stock Glimmer is not the
  limiting factor (see below), not refusals.

### Run

Same harness, suites and judges as sections 9 to 16: `event-v2` (120),
`ghidra-v3` (41, both workflows, 32k), `rules-v2` (19), `revdeck-v2` (first 6
samples, 64k), q8_0 KV, one-off benchmark Ollama 0.40.21 (own store, no egress),
every run inside GPU-queue lease windows (live jobs always went first). Files
are the publishers' GGUFs, SHA-256 checked against the Hugging Face LFS hash
(`downloads.tsv` on the host). Qwen3.5-family files got the `qwen3.5`
renderer and parser, Lynx the `gemma4` ones, Flint and Glimmer use the GGUF's own
chat template (Ollama 0.40.21 has `flint` and `muse-glimmer` architectures).

| Model (licence) | Events | Ghidra | Rev·Deck @64k | Rules | VRAM at 8k to 64k | Speed |
|---|---|---|---|---|---|---|
| **current pick** | Nano 95.0 | CyberBuddy-CyberOps-9B 90.5 | OrcaSAQ-2 98.5 | Agentic-27B-V2 100 | 13.4 / 5.4 / 17.5 / 14.9 GiB | see sections 9 and 13 |
| Cyber-Tiel-Neuromancer 27B-A3B IQ4_XS (MIT) | 68.7 | 75.9 (schema 0.90) | 73.9 | 66.3 | 13.8 to 14.4 GB | 100 tok/s, 2.4 s events |
| Vex-35B-A3B-CyberAgent i1-IQ3_M (Apache-2.0) | 60.2 | 80.7 | 64.0 | **0.0** (emits JSON-escaped text, no rule compiles) | 15.0 to 15.7 GB | 108 tok/s, 1.6 s events |
| Lynx-E4B-CyberAgent Q4_K_M (Apache-2.0) | 46.9 | 74.3 | 46.4 (tool calls valid 0.64) | 49.5 | 3.5 to 4.6 GB | 78 tok/s, 1.9 s events |
| CyberBuddy Sleeper-Believer CloudSec 9B Q4_K_M (Apache-2.0) | 35.2 | 74.9 | 43.5 (tool calls valid 0.50) | 48.4 | 5.2 to 6.4 GB | 59 tok/s |
| Flint-v1.1 UD-IQ3_XXS (Apache-2.0) | 0.0 (schema 0) | 26.1 (schema 0.02) | 70.1 | 18.9 | 14.3 to 15.1 GB | 97 tok/s |
| Muse Glimmer 30B Q4_K_M (Apache-2.0 + Usage Policy) | 0.0 (schema 0) | 5.4 | 71.1 | 55.8 | 15.8 to 16.2 GB | 19 tok/s, 27 s events, 107 s rules |
| **Qwen3.8-27B** general instruct, unsloth UD-Q4_K_M (Apache-2.0), thinking off | 93.9 | 82.8 | 71.6 (WannaCry 79.0; thinking off 70.7) | 90.5 | 15.2 GiB at 8k, 16.1 at 32k, 17.3 at 64k | 19.4 tok/s, 11.3 s events, 9.7 s rules |

Everything fit fully on the GPU at 64k. Flint and Glimmer always reason and
have no switch to turn it off (Flint's card asks for 32k output tokens; Glimmer
offers low to xhigh, and `Reasoning strength: low` in the system prompt, tried on
3 event cases with the new `LLMBENCH_SYSTEM_SUFFIX` hook, still spent the whole
512-token budget thinking). Under llm-worker's and Ghidra's 512-token JSON
contract that is a failure, as for gpt-oss and Foundation-Sec-8B-Reasoning in
section 9. On Rev·Deck, which allows 4,096 tokens per turn, both work but stay
well behind OrcaSAQ-2.

**Result: no model beats a current pick on any use case**, so there is no
switch to recommend. The closest is Vex on Ghidra (80.7 against 90.5, at three
times the VRAM), and Neuromancer on rules (66.3 against 100). Meta's Glimmer
is a capable agent model but is a 19 tok/s dense reasoner on this card, which
is the wrong shape for an always-on JSON pipeline.

### Qwen3.8-27B general instruct (2026-12-05, Xore's request)

`Qwen/Qwen3.8-27B` (Apache-2.0, released 2026-08-05) is one model with a
thinking switch (`enable_thinking`, on by default). Qwen publishes no GGUF, so
the file is `unsloth/Qwen3.8-27B-GGUF` `Qwen3.8-27B-UD-Q4_K_M.gguf`
(16,564,259,744 B, Apache-2.0, SHA-256
`1bce504dfecd84153666928a41d8a66706f0158d3a317bc5196b72819d7dc529`, matches the
Hugging Face LFS hash). The vision projector is not loaded. Imported into the
one-off 0.40.21 instance with the `qwen3.5` renderer and parser (the
`qwen3.8` name registers no tool or thinking capability). No MTP head, so it
decodes at 19.4 tok/s. This is the same base as the `qwen3.8:27b` rows of
section 9 (Ollama library Q4_K_M with projector, offloaded at 64k); the new
file fits fully on the GPU at 64k and runs on the current harness and judges.

| Suite | Qwen3.8-27B (thinking off) | Current pick | Qwen3.8-27B thinking on |
|---|---|---|---|
| Events (120) | 93.9, schema 1.00 | Nano 95.0 | 0.0, schema 0 (30 cases, 512 tokens all spent thinking) |
| Ghidra (41 x both workflows) | 82.8, schema 1.00 | CyberBuddy-CyberOps-9B 90.5 | 0.0, schema 0 (10 cases) |
| Rev·Deck @64k (6) | 71.6 (thinking off 70.7); WannaCry 79.0 | OrcaSAQ-2 98.5 | n/a, default is on |
| Rules (19) | 90.5, compiles, schema 1.00 | Agentic-27B-V2 100 | 88.3 (6 cases, 52 s p50) |

VRAM at q8_0 KV: 15,554 MiB at 8k, 16,480 at 32k, 17,728 at 64k (Rev·Deck run
17,519 MiB loaded), fully on the GPU. Speed 19.4 tok/s (11.3 s p50 for an event
answer, 5.1 s Ghidra, 9.7 s rules).

The 512-token JSON contract of events and Ghidra needs thinking off; with it on
the model spends the whole budget reasoning, as Flint and Glimmer do. Rev·Deck
allows 4,096 tokens per turn, so the Ollama default (thinking on) works there
and turning it off changes little. Rev·Deck on this run is far below the
97.1 that the old 3-sample #3706 round recorded for the library build (a
different harness version and file; not reconciled here): five of six samples
end at the step budget or without a `next_steps` block.

**Result: it beats no current pick on any suite** (closest: events, 1.1 points
behind Nano at 1.5 times the latency; rules 9.5 behind). No switch is
recommended. The GGUF was deleted after the run.

Harness change: `LLMBENCH_THINK=true|false` overrides the suites' thinking
switch for one run (unset by default). Per-run metrics:
`docs/benchmarks/llm-bench-4245/qwen38-27b-summaries.json`.

Harness changes in this section: `LLMBENCH_SYSTEM_SUFFIX` (per-run line appended
to the system prompt, for models that need a reasoning-strength line; unset by
default) and `rules.summarize` no longer fails when a request errored (the
qwen3.5 tool-call parser rejected a CloudSec answer, which crashed that model's
first rules run; it was re-run and is the figure above).

Per-model metrics: `docs/benchmarks/llm-bench-4245/fold-in-summaries.json`.
