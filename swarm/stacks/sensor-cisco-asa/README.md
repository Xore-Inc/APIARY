# sensor-cisco-asa (#3593, phase 6)

> `stack.yml` is generated from `addons/cisco-asa-honeypot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The Cisco ASA WebVPN and IKE decoy `hp-cisco-asa-honeypot` as a swarm stack
pinned to the homeserver (`node.labels.sensor == true`). It publishes host
ports 8443/tcp (WebVPN, container 8443) and 500/udp (IKE, container 500) in
`mode: host`. From the VPS, portbridge forwards public 8443 (TCP, PROXY
header) and public 500/udp (plain UDP relay) to `10.8.0.2`.

The image is the GHCR build of the same source as the Compose service
(`arcane/home/honeypot-cisco-asa-honeypot/cisco-asa-honeypot`), pinned by
digest from the `image-digests` manifest of Containers run 46406383429 (`main`
2c89a92a). Re-pinned to sha256:2e16822b (`sha-f3b56b2`, #3983: escaped quotes and
custom credential headers redacted before the event is written).
Re-pinned to sha256:7b799d02 (`sha-435300f`, #4150: X-Anyconnect-Platform kept
in events, credentials still redacted).

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
