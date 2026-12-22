# llm-bench: the LLM benchmark Ollama (#4245, #3587)

Part of epic #3587. It replaces the Compose project `llm-bench`
(`analysis/llm-bench/compose.yml`, container `llm-bench-ollama`). Both services
are pinned to the homeserver and **scaled to 0** (Xore, 2026-12-21). They run
only while a benchmark runs.

| Service | Image (GHCR, by digest) | Network | Host port |
|---|---|---|---|
| `bench-ollama` | `base-ollama:0.40.24`, same image and knobs as the `llm` stack | `isolated` (internal overlay, no route out) | none |
| `relay` | `honeypot-socat` | `front` + `isolated` | 127.0.0.1:11436 → `bench-ollama:11434` |

- `bench-ollama` keeps the Compose host directories: the benchmark model store
  `/var/lib/llm-bench/ollama` and the verified GGUF files `/var/lib/llm-bench/gguf`
  (read-only).
- It reserves the homeserver's single `NVIDIA-GPU` generic resource. Swarm
  therefore cannot start it while the `llm` stack holds the card. A scale-up
  with `llm` still running stays pending with `insufficient resources`.
  This only holds while **both** stacks really carry the reservation, which
  Arcane up to v3.4.2 drops on a plain sync. `stackctl deploy` puts it back
  (#4988, [`docs/SWARM-GPU.md`](../../../docs/SWARM-GPU.md)). Before a run,
  `ops/swarm/stackctl.py status llm` and `status llm-bench` must exit 0.
- The harness (`python -m llmbench`) runs on the host and talks to the relay
  at `http://127.0.0.1:11436`, which is the harness default (`LLMBENCH_OLLAMA`
  overrides it). A swarm overlay address is not reachable from the host.
- 11436 is on the host guard's loopback-only list, so the LAN, the tunnels, the
  VPS hub, local containers and IPv6 are all dropped.

Never touch `benchmark-ollama-3706` or `ghidra_ollama_models`. They belong to
the older #3706 benchmark and are not part of this stack.

## Running a benchmark

The GPU has one owner at a time:

1. Pause the live LLM consumers. This frees the card and `127.0.0.1:11434`.

   ```sh
   ops/swarm/stackctl.py pause llm ghidra
   ```

2. Scale this stack to 1 through Arcane:
   `PATCH /api/agents/0/swarm/services/<id>` with `{"replicas":1}`, once for
   `llm-bench_bench-ollama` and once for `llm-bench_relay`. The shell
   equivalent on a manager is
   `docker service scale llm-bench_bench-ollama=1 llm-bench_relay=1`. The sync
   is manual (no autoSync), so nothing scales it back during the run. Wait for
   both tasks to be healthy (`ops/swarm/stackctl.py status llm-bench`).
3. Run the harness as in [docs/llm-benchmark.md](../../../docs/llm-benchmark.md#running-it).
   The GPU lease still works: the live Ollama is gone, so it has nothing to
   unload.
4. Scale both services back to 0, the same way.
5. Restore the live consumers:

   ```sh
   ops/swarm/stackctl.py resume
   ```

**KV-dtype sweep.** Change the cache type for the run with
`docker service update --env-add OLLAMA_KV_CACHE_TYPE=f16 llm-bench_bench-ollama`.
Afterwards, restore the file's spec with `ops/swarm/stackctl.py deploy llm-bench`,
which also scales the stack back to 0.

## Deploy, rollback

```sh
ops/swarm/stackctl.py ensure llm-bench     # first time: creates the GitOps sync
ops/swarm/stackctl.py deploy llm-bench     # after a digest bump
```

**Rollback to Compose.** The cutover left `llm-bench-ollama` stopped with
`restart=no` (listed on #3956). To roll back:

1. Keep the stack at 0.
2. Run `docker start llm-bench-ollama`.
3. Point the harness at the container with `--container llm-bench-ollama`.

The Compose service is behind the `legacy` profile, so a plain `up` starts
nothing.
