"""Use-case LLM benchmark for APIARY (#4245).

One suite per thing APIARY actually asks a local model to do (event/session
analysis, Ghidra triage, Rev·Deck agentic runs, YARA/Sigma rule generation),
built from real captured data that never leaves the homeserver, run against
the benchmark's own Ollama while holding a GPU-queue lease. See
docs/llm-benchmark.md.

Standard library only, except where a suite reuses a production contract
that itself needs a dependency (the event suite imports llm-worker's pydantic
contracts so it scores against exactly what production validates).
"""

__version__ = "1.0.0"
