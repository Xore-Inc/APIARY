# vps-capture (#3595, #3587 phase H step 1)

The VPS's passive capture sensors as a stack pinned to the edge node
(`node.labels.edge == true`): `zeek` (af_packet on the public interface) and
`huginn-sidecar` (passive fingerprints). Both join the external `host` network
with `NET_RAW`/`NET_ADMIN`, as their Compose services did.

The images are CI's GHCR builds of `vps/zeek` and `vps/huginn-sidecar`
(the Compose file built them locally). The VPS's own docker is not logged in
to GHCR; swarm tasks pull with the registry auth Arcane deploys with, as the
`edge-*` stacks do.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
