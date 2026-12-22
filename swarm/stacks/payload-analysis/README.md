# payload-analysis (#4806, #3587 phase D step 1)

`hp-payload-dedupe` and `hp-yara-scanner` from the Compose project
`honeypot-payload-analysis` as a stack pinned to the homeserver
(`node.labels.sensor == true`). Neither has a network: both sit on the stack's
internal `isolated` overlay (`10.200.48.0/24`), which nothing else joins, in
place of `network_mode: none`. They reuse the named volumes `dionaea-lib`,
`dashboard-state` and `yara-results` and the same host binds.
`dedupe-payloads.py` is the swarm config `payload-analysis_dedupe_script_vN`
from `configs/` (kept equal to its source by
`scripts/tests/test_4806_payload_analysis_stack.py`; bump `N` when it changes).

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
