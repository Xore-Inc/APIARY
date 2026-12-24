# edge-tanner (#3595, phase 8)

The socat between the `oidc-tanner` gateway and Tanner on the homeserver
(`10.8.0.2:19091`, `:8091`), as a swarm stack pinned to the VPS
(`node.labels.edge == true`). Fifth edge service, after `edge-arkime`, with a live upstream.

Network: the stack owns the attachable overlay `edge-tanner_gw`
(`10.200.14.0/24`). The socat answers there as `socat-hp-tanner`, the name
the gateway uses (`OAUTH2_PROXY_UPSTREAMS`). Egress to
`10.8.0.2` leaves through `docker_gwbridge`, masqueraded to `10.8.0.1` on
`wg0`, the same source the Compose socat had.

Traefik's direct service `honeypot-tanner` (`http://socat-hp-tanner:8091`)
is referenced by no router (the `tanner.<domain>` router uses `oidc-tanner`);
Traefik is not on the overlay, so that unused service no longer resolves.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

## The gateway (#3595 step 4)

Since step 4, this stack also runs the gateway as the service `oidc`. It was
the Compose `oidc-tanner`. Traefik reaches it on the internal overlay
`edge-tanner_front` under the old name, and it reaches the socat on `gw`.
The settings are in `../vps-edge/README.md`.
