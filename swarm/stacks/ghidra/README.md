# ghidra: the Ghidra tooling on the homeserver (#4974)

Part of epic #3587. It has four services, all pinned to the homeserver
(`node.hostname == supermicro`). Together they replace the Compose project
`ghidra` (`analysis/ghidra/docker-compose.ghidra.yml`, containers `ghidra-*-1`).

| Service | Image (GHCR, by digest) | Host port | Used by |
|---|---|---|---|
| `ghidra` | `honeypot-ghidra` (`analysis/ghidra/service`) | 127.0.0.1:9090 | ghidra-worker, gpu-queue drain; revdeck as `ghidra:9090` |
| `statictools` | `honeypot-ghidra-statictools` (`analysis/ghidra/statictools`) | 127.0.0.1:9091 | ghidra-worker |
| `revdeck` | `honeypot-revdeck` (`analysis/ghidra/revdeck-proxyfix/Dockerfile`) | 127.0.0.1:19500 (container 5000) | ghidra-worker, gpu-queue drain (`REVDECK_API_BASE`) |
| `ollama-loopback` | `honeypot-socat` | 127.0.0.1:11434 | ghidra-worker, gpu-queue drain, model-drift, llm-injection-suite |

The model is the untouched `llm` stack. `revdeck` and `ollama-loopback` reach
it as `ollama:11434` on its overlay `llm_ollama`. `ollama-loopback` is only a
forwarder that keeps `127.0.0.1:11434` working for the host units.

## Loopback-only ports

Compose bound all four ports to `127.0.0.1`. A swarm port cannot be bound to a
single address: `mode: host` publishes on every address of the node. The four
ports are therefore in `ops/firewall/hosts/homeserver-swarm-loopback-ports.txt`.
For those ports, `home-swarm-host-guard` drops every NEW flow that Docker's
publish DNAT rewrote, before the hub and local-bridge exemptions. The LAN, the
fibre and WireGuard tunnels, the VPS hub and local containers that use a host
address are all refused.

Host processes connect to `127.0.0.1:<port>`. That address is excluded from
Docker's nat OUTPUT rule, so `docker-proxy` answers. It is host-local and never
passes FORWARD. Inside the stack, `revdeck` talks to `ghidra` on the overlay.

`scripts/check-swarm-stacks.py` accepts a homeserver port from either guard list
and refuses a port that is in both.

## Volumes

The Compose volumes are kept under their names and declared `external`, so the
stack never creates or removes them:

- `ghidra_ghidra_projects`: Ghidra projects.
- `ghidra_revdeck2_data`: Rev·Deck chats and recovery output, owned by uid 10001.
- `ghidra_revdeck2_logs`: Rev·Deck logs, owned by uid 10001.

`ghidra_ollama_models` belongs to the legacy Ollama and the #3706 benchmark.
This stack does not use it, and nothing here may touch it.

## Rev·Deck image

The Dockerfile next to the ProxyFix shim fetches
`biniamf/ai-reverse-engineering` at `REVDECK_REF`, the commit pinned in
`analysis/ghidra/install-analysis-host.sh`. It then repeats upstream's
`webui/Dockerfile`, with these differences:

- it uses the fleet's digest-pinned Python base;
- the shim and `preset_prompts.js` are baked in;
- it runs `wsgi_proxyfix:app`.

To bump Rev·Deck:

1. Change the commit in both places. `scripts/tests/test_3587_revdeck_image.py` checks that they agree.
2. Merge, so CI pushes the image.
3. Re-pin the digest here from the main run's `image-digests` artifact.
4. Deploy.

`API_KEY` is left unset. Ollama ignores it, and Rev·Deck sends `not-used`.

## Deploy, pause, rollback

From the admin workstation, through Arcane:

```sh
ops/swarm/stackctl.py ensure ghidra     # first time: creates the GitOps sync
ops/swarm/stackctl.py deploy ghidra     # after a digest bump
ops/swarm/stackctl.py status ghidra
```

Every service is `apiary.pause: unit`. The #3706 benchmark container
(`benchmark-ollama-3706`) binds `127.0.0.1:11434` and holds the GPU, so it runs
with both stacks paused:

```sh
ops/swarm/stackctl.py pause llm ghidra
# ... benchmark ...
ops/swarm/stackctl.py resume
```

**Rollback to Compose.** The cutover left the Compose containers `ghidra-ghidra-1`,
`ghidra-statictools-1`, `ghidra-revdeck-1` and `ghidra-ollama-loopback-1`
stopped with `restart=no`. They are listed on #3956. To roll back:

1. Run `ops/swarm/stackctl.py pause ghidra` to free the ports.
2. On the homeserver, run `docker start ghidra-ghidra-1 ghidra-statictools-1 ghidra-revdeck-1 ghidra-ollama-loopback-1`.

The Compose services in `analysis/ghidra/docker-compose.ghidra.yml` are behind
the `legacy` profile, so a plain `up` starts nothing.

`install-analysis-host.sh` no longer starts containers. It checks that the
stack answers on the four loopback ports, checks that the triage model is in the
`llm` stack's Ollama, and installs the host-side worker and its units.
