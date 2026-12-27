# alertmanager

Takes the backend's ingestion-stall alert (APIARY#4477), groups it, keeps
silences and sends mail. No published port; only the backend talks to it.

## Deploy

1. `backend-api` first: it owns the `alerts` overlay.
2. `ops/swarm/stackctl.py deploy alertmanager`.
3. Switch the sending on in the dashboard. It is off by default.

## Mail

Without `ALERT_SMTP_SMARTHOST` no mail is sent. With a mailbox:

1. `ops/swarm/stackctl.py secret create alertmanager_alert_smtp_password_v1 -`
   (the password on standard input).
2. In `stack.yml` set `ALERT_SMTP_SMARTHOST`, `ALERT_SMTP_FROM` and
   `ALERT_SMTP_USERNAME`, give the service the secret as
   `alert_smtp_password`, and declare it under `secrets:`.
3. Deploy. A wrong file fails the check at start and swarm keeps the old task.

`ALERT_SMTP_REQUIRE_TLS=false` is for a local test receiver only.

## Way back

Switch the sending off in the dashboard. The backend then silences what this
service still holds, so nothing is repeated or reported; the dashboard keeps
recording. To remove the service, scale it to 0; the backend shows it as not
reachable.
