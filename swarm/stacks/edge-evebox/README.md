# edge-evebox (#3595, phase 8)

The socat between the `oidc-evebox` gateway and EveBox on the homeserver
(`10.8.0.2:19636`, evebox `:5636`), as a swarm stack pinned to the VPS
(`node.labels.edge == true`). Third edge service after `edge-unsloth` and
`edge-revdeck` (both since retired, #4072 and #4152), and the first with a live
upstream.

Network: the stack owns the attachable overlay `edge-evebox_gw`
(`10.200.12.0/24`). The socat answers there as `socat-hp-evebox`, the name
the gateway uses (`OAUTH2_PROXY_UPSTREAMS`). Egress to
`10.8.0.2` leaves through `docker_gwbridge`, masqueraded to `10.8.0.1` on
`wg0`, the same source the Compose socat had.

Traefik's direct service `honeypot-evebox` (`http://socat-hp-evebox:5636`)
is referenced by no router (the `evebox.<domain>` router uses `oidc-evebox`);
Traefik is not on the overlay, so that unused service no longer resolves.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

## The gateway (#3595 step 4)

Since step 4, this stack also runs the gateway as the service `oidc`. It was
the Compose `oidc-evebox`. Traefik reaches it on the internal overlay
`edge-evebox_front` under the old name, and it reaches the socat on `gw`.
The settings are in `../vps-edge/README.md`.
