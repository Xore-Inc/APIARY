# Approved local-model qualification record

This file is generated with the reviewed manifest. Model promotion is explicit; runtime drift never edits it.

| Slot | Exact model | Approval date | Archived report SHA-256 | Decision record |
|---|---|---|---|---|
| ghidra | `qwen3:14b@sha256:bdbd181c33f2ed1b31c972991882db3cf4d192569092138a7d29e973cd9debe8` | 2026-08-05 | `70c394e808ba4a2e4a187432e25f19457d941a7f2963667cdcf7bd016cef0b2d` | GitHub issue #636, correcting runtime.environment.OLLAMA_CONTEXT_LENGTH to match the already-deployed 32768 value (missed in the original #568 promotion; caught live by honeypot-model-drift.timer after install-analysis-host.sh was actually run end to end for the first time) |
| revdeck | `apiary/orcasaq-2-27b:64k@sha256:fae77e6c0b94dff34d828d856698837d7f2e463e4e020b7e98396d521daea59d` | 2026-12-02 | `477d9361a874e991ec44edd21691b27fa909e1406d19d8d64b65a33c7b34aafa` | #4245 phase 3, Xore decision 2026-12-02: qualified by the use-case benchmark (docs/llm-benchmark.md section 9, archived as docs/benchmarks/llm-bench-4245/round2-summaries.json, whose SHA-256 is report_sha256), not by evaluate-models.py; the gates below are the older harness's and were not re-run. revdeck-v2 at 64k quality 98.5 (qwen3:14b at 40k 67.5). |
| sessions | `apiary/orcacyber-nano:mix-13g@sha256:2e8d8c790da9a4390720f3326c9285c7969b3d6446d8f37ee717e0ad8e8d56ac` | 2026-12-02 | `477d9361a874e991ec44edd21691b27fa909e1406d19d8d64b65a33c7b34aafa` | #4245 phase 3, Xore decision 2026-12-02: qualified by the use-case benchmark (docs/llm-benchmark.md section 9, archived as docs/benchmarks/llm-bench-4245/round2-summaries.json, whose SHA-256 is report_sha256), not by evaluate-models.py; the gates below are the older harness's and were not re-run. event-v2 quality 95.0 (qwen3:14b 77.0). |

Rollback restores a specifically named backup; no latest/automatic selection is allowed.
