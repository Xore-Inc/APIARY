# Approved local-model qualification record

This file is generated with the reviewed manifest. Model promotion is explicit; runtime drift never edits it.

| Slot | Exact model | Approval date | Archived report SHA-256 | Decision record |
|---|---|---|---|---|
| ghidra | `apiary/cyberbuddy-cyberops-9b:q4_k_m@sha256:43ac3a9a5f75d6223ff720c6fb4a62799b299ff4576cca312a0ab2bbb0c7a8f1` | 2026-12-04 | `5d9ff5aa9a7ce2c58f60e42b8fa22fc6e2ba65d9213957441a535612b558aff3` | #4245 phase 3, Xore decision 2026-12-04 (for now, search continues): ghidra-v3 90.5 against qwen3:14b 89.9, stability 1.00 over two repeats (docs/llm-benchmark.md section 13, archived as docs/benchmarks/llm-bench-4245/ghidra-v3-qwen4-summaries.json, whose SHA-256 is report_sha256); evaluate-models.py gates not re-run (#4331). |
| revdeck | `apiary/orcasaq-2-27b:64k@sha256:fae77e6c0b94dff34d828d856698837d7f2e463e4e020b7e98396d521daea59d` | 2026-12-02 | `477d9361a874e991ec44edd21691b27fa909e1406d19d8d64b65a33c7b34aafa` | #4245 phase 3, Xore decision 2026-12-02: qualified by the use-case benchmark (docs/llm-benchmark.md section 9, archived as docs/benchmarks/llm-bench-4245/round2-summaries.json, whose SHA-256 is report_sha256), not by evaluate-models.py; the gates below are the older harness's and were not re-run. revdeck-v2 at 64k quality 98.5 (qwen3:14b at 40k 67.5). |
| sessions | `apiary/orcacyber-nano:mix-13g@sha256:2e8d8c790da9a4390720f3326c9285c7969b3d6446d8f37ee717e0ad8e8d56ac` | 2026-12-02 | `477d9361a874e991ec44edd21691b27fa909e1406d19d8d64b65a33c7b34aafa` | #4245 phase 3, Xore decision 2026-12-02: qualified by the use-case benchmark (docs/llm-benchmark.md section 9, archived as docs/benchmarks/llm-bench-4245/round2-summaries.json, whose SHA-256 is report_sha256), not by evaluate-models.py; the gates below are the older harness's and were not re-run. event-v2 quality 95.0 (qwen3:14b 77.0). |

Rollback restores a specifically named backup; no latest/automatic selection is allowed.
