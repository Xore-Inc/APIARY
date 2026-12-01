# Use-case LLM benchmark (#4245)

Phase 1 and 2 of epic #4245: what APIARY asks a local model to do, which
models are worth testing for each job, one benchmark suite per job built from
real captured data, and how each candidate fits the shared RTX 4000 Ada
(20 GB). Phase 3 (switching models) waits for review of these results.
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
python -m llmbench fit --models … --contexts 8192,16384,32768,49152,65536
python -m llmbench report /var/lib/llm-bench/runs/<run>
```

Until the drainer change is deployed on the host, keep `--window` under the
old drainer's 1,200 s stale bound (the first run used 1,100 s).

<!-- results -->
