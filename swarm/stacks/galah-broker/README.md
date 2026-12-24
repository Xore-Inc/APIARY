# Galah broker migration (#3591)

This stack moves the existing stateless `galah-llm-broker` process from the
homeserver Compose project into Arcane GitOps Swarm. It deliberately has no
published port or host mount. The front overlay contains Galah and the broker;
the broker reaches Ollama on the `llm` stack's overlay. Galah never joins the Ollama
network. Both overlays are encrypted and use the fleet's 1310 overlay MTU.

The image is pinned to
`sha256:e7f48b58804f3c19766190eba95c33aa96df5a83cb7e5e17d091a107cc032886`,
the `main`/`sha-8e71cee` build of `main` commit
`8e71cee4fb0453ddedac32571d7421f625cbab2b`, pushed by the `galah-llm-broker`
job of [Containers run 39155280488](https://github.com/Xore-Inc/APIARY/actions/runs/39155280488).
That job succeeded. The run as a whole is red only because of the unrelated
`tanner-phpox` row, so it published no `image-digests` artifact. The digest
is taken from the job's push log and the GHCR tag instead. Its BuildKit
provenance records `vcs:revision` `8e71cee4…` and build context
`arcane/home/honeypot-galah/galah-llm-broker`. That commit contains
#3688 (`60a03cb6`): fail fast when Ollama is unavailable, plus the #3666
`MAX_INFLIGHT` cap that this stack sets. The broker build context has not
changed since `60a03cb6`. The previous pin (`sha256:5f6ce56a…`, built from
`81a8d574`) predates #3688 and has no in-flight cap. With that image,
`MAX_INFLIGHT` below would be silently ignored.

## Networks

Galah joins `galah-broker_front` (the broker answers there as
`galah-llm-broker`). The broker reaches Ollama on the `llm` stack's overlay
`llm_ollama`, so the `llm` stack must be deployed before this one, and this one
before `sensor-galah`. `back` has no other member any more.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
