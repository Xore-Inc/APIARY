# Severity, category and technique of a sensor event

Since #3559 every new event in `honeypot-v2-*` says what kind of event it is, and an
event with evidence says how serious it is.

## Severity

`backend-service/src/ip_enrichment/severity.rs` rates an event from what happened in it
and writes `honeypot.canonical_severity`. The ingest pipeline adds the number.

| `honeypot.canonical_severity` | `event.severity` | Evidence |
|---|---|---|
| `critical` | 99 | a file reached the sensor, or a control command to industrial equipment (DNP3 direct operate) |
| `high` | 73 | a login that worked, a command that ran, a device restart or configuration write |
| `medium` | 47 | a login attempt, an exploit or a download tried in a request |
| `low` | 21 | scanning, reading from an industrial device |
| absent | absent | nothing to rate: a bare connection, a name in an RDP cookie |

An event without evidence stays unrated; there is no default. Suricata alerts keep their
own rating, `suricata.eve.alert.severity` (1 is the most severe).

## Category

`event.category` holds ECS categories, as a list: `web`, `authentication`, `process`
(a command), `file` (a captured file), or `network` when nothing else fits. `event.kind`
is `event`. The sensor's own attack class (`scan`, `secret-hunt`, `login-probe`, ...) is in
`honeypot.category`. Before #3559 `event.category` held a copy of that class; stored
events keep it.

Two families deviate from ECS on purpose: `event.category` is the log name on Zeek
documents and the event type on Suricata documents. Both are what their queries filter by.

## Technique

`ip_enrichment/attck.rs` names the ATT&CK techniques, and the ingest pipeline validates
them and writes `threat.technique.*` (`threat.technique.subtechnique.*` for a
sub-technique). T1059 (command execution) needs a command. The body of a request to a web
decoy counts only when it names a shell or a downloader; until #3559 every posted form on
the VPN decoy was counted as command execution.
