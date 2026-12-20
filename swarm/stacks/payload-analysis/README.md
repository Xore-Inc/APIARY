# payload-analysis (#4806, #3587 phase D step 1)

`hp-payload-dedupe` and `hp-yara-scanner` from the Compose project
`honeypot-payload-analysis` as a stack pinned to the homeserver
(`node.labels.sensor == true`). Neither has a network: both sit on the stack's
internal `isolated` overlay (`10.200.48.0/24`), which nothing else joins, in
place of `network_mode: none`. They reuse the named volumes `dionaea-lib`,
`dashboard-state` and `yara-results` and the same host binds.
`dedupe-payloads.py` is the swarm config `payload-analysis_dedupe_script_vN`
from `configs/` (kept equal to the Compose copy by
`scripts/tests/test_4806_payload_analysis_stack.py`; bump `N` when it changes).

The Compose services stay as `legacy` rollback copies.

## Cutover

1. Record the state: `/opt/stacks/apiary/state/dedupe/payload-dedupe.json`
   mtime and `results.json` in the `yara-results` volume (mtime, sample count).
2. `docker stop hp-payload-dedupe hp-yara-scanner` (kept as the rollback; never
   two writers on one state file).
3. `ops/swarm/stackctl.py ensure payload-analysis`.
4. Prove:
   - both tasks run on `supermicro`, `healthy`;
   - inside a task: no default route, and the only address is its own on
     `isolated`;
   - the dedupe state file is rewritten by the new task (it runs once at start,
     then every hour) and `results.json` is rewritten within one scan interval
     (15 min) with a sample count no lower than before;
   - Arcane lists the stack and its sync is `success`.

## Rollback

```bash
docker service scale payload-analysis_payload-dedupe=0 payload-analysis_yara-scanner=0
# on the homeserver:
docker start hp-payload-dedupe hp-yara-scanner
```
