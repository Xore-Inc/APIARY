# Use-case LLM benchmark (#4245)

Phase 1 and 2 of epic #4245: what APIARY asks a local model to do, which
models are worth testing for each job, one benchmark suite per job built from
real captured data, and how each candidate fits the shared RTX 4000 Ada
(20 GB). Sections 1–8 are the first round (2026-12-01); **section 9 is the
widened round (2026-12-02) and supersedes their numbers and
recommendations.** Phase 3 (switching models) waits for Xore's decision.
**No production model has been changed.**

Code: [`analysis/llm-bench/`](../analysis/llm-bench/). Serving stack:
[`analysis/llm-bench/compose.yml`](../analysis/llm-bench/compose.yml).
Tests: `python analysis/llm-bench/tests/test_llmbench.py` (CI runs it).

## 1. Inventory: every LLM call in APIARY

Measured 2026-12-01 from the code paths, the live Ollama log and the
`llm-analysis` index. "Live Ollama" is the `llm_ollama` swarm service
(`ollama/ollama:0.40.16`, `OLLAMA_CONTEXT_LENGTH=32768`, `OLLAMA_KV_CACHE_TYPE=q8_0`,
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
| Sandbox report summary + Sigma | planned (#4146): job types `sandbox-report-summary`, `sandbox-report-sigma` | – | – | summary text; Sigma linted before it is offered | CAPE behaviour summary | per sandbox run | – |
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

* Its own Ollama (`llm-bench-ollama`, same image digest and runtime knobs as
  the live service), own model store (`/var/lib/llm-bench/ollama`), on an
  internal Docker network: no route out, no pulls, nothing published.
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
# on the homeserver, from a checkout of this repository
docker compose -p llm-bench -f analysis/llm-bench/compose.yml up -d
cd analysis/llm-bench
# build (reads ES with a user that may read llm-worker-state, llm-analysis, cape-analysis-v1)
sudo env GPU_QUEUE_ES_HOST=https://elasticsearch:9243 GPU_QUEUE_ES_NETWORK=apiary-es-clients \
  GPU_QUEUE_ES_CURL_CONFIG=/etc/apiary/es-clients/<reader>.curlrc \
  python -m llmbench build event --out /var/lib/llm-bench/suites/event-v1.json
# run (lease on by default; the GPU-queue curl config is root-only)
sudo env GPU_QUEUE_ES_HOST=https://elasticsearch:9243 GPU_QUEUE_ES_NETWORK=apiary-es-clients \
  python -m llmbench run event --suite-file /var/lib/llm-bench/suites/event-v1.json --models qwen3:14b,…
python -m llmbench fit --models … --contexts 32768,65536,98304,131072 --kv-type q8_0 --stop-on-offload
# KV dtype sweep: recreate the benchmark Ollama with another cache type first
LLM_BENCH_KV_CACHE_TYPE=f16 docker compose -p llm-bench -f analysis/llm-bench/compose.yml up -d --force-recreate bench-ollama
# architectures 0.40.16 cannot load (inkling2_loop): the 0.40.19 side instance
docker compose -p llm-bench -f analysis/llm-bench/compose.yml --profile next up -d bench-ollama-next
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

#4252 (llm-worker re-analyses identical transcripts), #4253 (ungrounded
T1098/T1098.004 stored), #4254 (`extract_iocs` keeps shell syntax in URLs),
#4255 (Ghidra analyses UPX-packed samples without unpacking). Template note
on #3706.
