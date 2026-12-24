# vps-suricata (#3595, #3587 phase H step 2)

Suricata on the VPS as a stack pinned to the edge node (`node.labels.edge ==
true`): `suricata` (af-packet on the public interface, eve.json and pcaps under
`/opt/stacks/apiary/logs/suricata`), `rules-refresh` (the 6-hourly
`suricata-update` plus a live reload) and `log-maintenance` (retention of the
rotated eve files). `suricata-update`, the one-shot that fills the rules volume
`vps_suricata-rules`, stays a default Compose service (#4910).

The refresh reloads the engine over Suricata's unix command socket
(`suricatasc -c reload-rules`, `unix-command` in `suricata.yaml`) on the
stack volume `run`, mounted at `/var/run/suricata` in both tasks. The Compose
pair shared a PID namespace for `SIGUSR2` instead; swarm has no such option.

HOME_NET, EXTERNAL_NET and `threshold-file` are written into a runtime copy
of `suricata.yaml` (`/etc/suricata/suricata-runtime.yaml`, rendered by
`suricata-runtime-conf.sh` before the image entrypoint runs) and never passed
as `--set` (#4921). A live reload re-reads the `-c` file without command-line
overrides: with `--set`, every reload put the `192.168.0.0/16` placeholder
back, so no `-> $HOME_NET` rule (all local 920xxxxx rules, most ET rules)
matched after the first refresh, and the suppressions were gone. After a
reload the engine log must say `Threshold config parsed: 8 rule(s) found`,
not `0`.

`configs/` holds byte-identical copies of `vps/suricata/*` and the two
scripts (`scripts/tests/test_3595_vps_suricata_stack.py`). After changing one
of them, copy it again and bump its `vps-suricata_*_vN` name.

## Secrets

HOME_NET and EXTERNAL_NET name the VPS address, so they are secrets, created
once on a manager from the VPS Compose `.env` without putting the value on a
command line:

```bash
# on the VPS
sed -n 's/^SURICATA_HOME_NET=//p' /root/vps/.env | tr -d '\n' | docker secret create vps-suricata_home_net_v1 -
# SURICATA_EXTERNAL_NET in that .env is `!$SURICATA_HOME_NET`, which Compose
# interpolates; the secret holds the rendered value.
printf '!%s' "$(sed -n 's/^SURICATA_HOME_NET=//p' /root/vps/.env)" | docker secret create vps-suricata_external_net_v1 -
```

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
