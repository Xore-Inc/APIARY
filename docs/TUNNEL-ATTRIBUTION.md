# Tunnel attribution: the portbridge join

How a honeypot event that arrived through the VPS portbridge gets the real
client address, why it stopped working (#3573), and how to deploy the fix and
backfill the history.

## The path

```
attacker ──► VPS portbridge (public port) ──WireGuard──► homeserver sensor
                 │ logs one JSON line per connection:
                 │ src_ip (the client), via_port (the tunnel-side
                 │ source port it dialled from), target, proto, time
                 ▼
     /opt/stacks/apiary/logs/portbridge/portbridge.json (VPS)
                 │ sshfs, read-only, on the homeserver
                 ▼
 backend-worker-enrichment (hp-apiary-worker-enrichment, uid 65534)
   tails each sensor log, replaces the tunnel peer with the client,
   writes logs/enriched/*.json ──► Filebeat ──► geoip-honeypot ──► honeypot-v2
```

A sensor that does not parse PROXY protocol sees the WireGuard peer
(`10.8.0.1`) as its client and the portbridge `via_port` as the client's
source port (iptables DNAT preserves it). That port and the time are the join
key. The same log also reaches Elasticsearch as `portbridge-v2-*`, which is
what the backfill joins against.

## What went wrong (#3573)

Observed on 2026-10-09:

- About 6.3M of 10.1M `honeypot-v2` documents had no `source.ip`. Their only
  address was the tunnel peer (4.86M) or loopback (305k).
- `cowrie`, `conpot`, `dionaea` documents with `source.ip`: about 1,000 out of
  6.0M since 2026-09-17, i.e. the join had attributed essentially nothing
  since the data begins.
- The worker's own stats showed `timed_out` equal to `attempted` for cowrie,
  and nothing else.
- `docker exec hp-apiary-worker-enrichment head -c1 /logs/portbridge/portbridge.json`
  failed with `Permission denied`. The file is `root:root 0640` on the VPS; the
  worker runs as `nobody`.
- `/etc/fstab` mounted the portbridge directory with `default_permissions`,
  which makes the kernel enforce those modes locally. #1677 had removed that
  option from the live fstab once, but `scripts/install-homeserver.sh` still
  wrote it, and the 2026-09 Rocky 10 rebuild put it back.
- The worker's `ViaMapBuilder` dropped the read error, so the map stayed empty
  and every tunnel line timed out unattributed, with no error logged.
- The join itself was fine on a live sample. A cowrie line on source port
  48132 at 23:31:45 and the portbridge dial on `via_port` 48132 at 23:31:44 to
  `10.8.0.2:19023` match.

Conclusion: it was a permissions regression with a silent failure, and the
join logic was not at fault. Separately, the join's rule (newest dial within
six hours) could name the wrong client, so it was tightened in the same
change. See below.

## Why not PROXY protocol for these sensors

portbridge already sends PROXY v1 wherever the sensor can parse it (the `:pp`
rules). The rest can't:

- **cowrie**: Twisted's `haproxy:` endpoint parsed the header but did not apply
  the address, and threw per connection (see `cowrie/cowrie.cfg`). It also
  rejects header-less connections, which would break the healthcheck.
- **dionaea** has no PROXY support.
- **UDP** (conpot SNMP/BACnet/IPMI, SIP, DNS, IKE) has no PROXY v1 form.
- **History**: PROXY only helps new connections. The backfill needs the join
  anyway.

So the join is the mechanism, and #3573 makes it work and makes it safe.

## The join rule

Implemented in `backend-service/src/ip_enrichment/viamap.rs` (`resolve`) and
mirrored constant for constant in `scripts/backfill-tunnel-attribution.py`.

| Input | Source |
|---|---|
| via_port | the sensor's source port (`src_port`, hellpot `REMOTE_ADDR`, sentrypeer `source_ip`, galah `srcPort`, beelzebub `event.SourcePort`, dionaea incident `remote_port`) |
| connection start | the earliest line of the session for cowrie (`session`), conpot TCP (`session_id`), mailoney (`src_port` + `session_id`, trusted for 15 minutes because the counter restarts with the container; its `mail-body` line is written seconds after the envelope lines) and dionaea incidents (connection `id`); otherwise the line's own time |
| target port | where the sensor's port equals portbridge's target: dionaea, mailoney, dns-honeypot, cisco-asa, hellpot (8080), galah (8888), conpot (SNMP mapped 161→19161); cowrie on its way back without a PROXY header, mapped 2222→19022, 2223→19023; elasticpot mapped 9200→9201 (Compose publishes `9201:9200`) |
| transport | the sensor's own field, or known per sensor; TCP and UDP ports are separate namespaces |

A dial matches when it was stamped from `DIAL_LEAD_SECONDS` (4) before the
connection start to `CLOCK_SKEW_SECONDS` (2) after it, on a compatible
transport and target. That window was measured. On 10,000 cowrie connects, the
sensor stamp minus the dial stamp was 0 s for 27%, 1 s for 69% and 2 s for 4%.
Everything else was unrelated reuse of the port.

galah's raw door is the one TCP exception (#4994): galah stamps its line when
the LLM answer is finished, so its lead is 104 s (`GALAH_DIAL_LEAD_SECONDS`:
its 100 s WriteTimeout plus the usual 4). The target port is always known
there, so the port check and the ambiguity rule still hold.

| Case | Result |
|---|---|
| TCP, one client in the window | attributed |
| TCP, two different clients in the window | **ambiguous** |
| TCP without a known target, another client on the port in the 600 s before | **ambiguous** (a late line could otherwise meet an unrelated reuse) |
| UDP | the newest dial up to 3600 s back is the session (one socket per session, exclusive while it lives); ambiguous only if a rival is too close to the line to order |
| no dial | **unmatched** (live: retried for `PENDING_TIMEOUT`, then flushed) |
| no usable sensor time | never joined against a timed dial |

A stamp the worker can't read makes a line unmatched, silently: from
2026-12-02 to #4996 every elasticpot event was, because its stamp had both an
offset and a `Z` (`...+00:00Z`).

A wrong target-port mapping can only cost a match. While a connection is
open, no other connection can dial the same target from the same source port.

Live only: an attribution is held back until the map has read past the end of
its window, so a rival dial that is still in flight can't be missed. Backfill
only: a window that overlaps a gap in `portbridge-v2` (no dial at all for more
than 300 s) is `no_coverage` and never attributed.

### conpot's UDP services (#5101)

From 2026-12-02 no SNMP, BACnet or IPMI event had a client address, for two
reasons:

- The newer conpot writes `event_time`, `protocol` and `session_id` where the
  worker read `timestamp`, `data_type` and `id`, so a line had no usable time.
- conpot looks a session up by protocol and address, and behind the relay every
  client has the same address. A second client got the first one's session, and
  its events the first one's port: for five seconds with SNMP and BACnet, for as
  long as the process ran with IPMI. `udp_session_patch.py` in the conpot image
  compares the port too, for UDP only.

Lines written before that image carry the port of the client that *opened* the
session. The backfill therefore joins them at `session_time`, and a line that did
not open its session is `ambiguous` when another client dialled the same service
between 120 s before the session (how long portbridge keeps a silent client) and
the line. The worker joins a conpot UDP line on its own time, never on the
session's.

## Doors only the proxy chain can reach

galah (8890), hellpot (8090) and snare in front of tanner are dialled by
Traefik through socat, never by portbridge, so there is no dial to join. The
client is in `X-Forwarded-For`, and `proxied_client` (`sensors.rs`) reads it
only as far as the chain vouches for it (#4997). Traefik appends the peer it
saw and first drops the header unless that peer is Cloudflare, so one hop is
the caller itself, and with two or more Cloudflare was the peer and its
`Cf-Connecting-Ip` (or the second-to-last hop) is the client. Without a hop
from Traefik the event stays unattributed.

## TFTP: two hops

dionaea sees the tftp-relay's address, and the relay sees the tunnel peer
(#4180). The relay's `sessions.json` maps its port to `client_ip` and
`client_port`; when the client is the tunnel peer, `client_port` is
portbridge's `via_port` and the ordinary UDP join answers. Lines from a relay
that didn't log `client_port` yet come out `unmatched`. dionaea's connection
events and its incident records are both joined this way.

## Connections the relay turned away

A connection above one of the relay's limits is closed before the sensor is
dialled. Its record has `"event":"refused"` and a `reason`, and no `via_port`, so
the join never uses it. Behind the proxy the relay cannot name the visitor:
there `portbridge-refused.json` gets one `"event":"refused_count"` record a minute
with the reason and the number
([limits for a slow answer](../swarm/stacks/vps-portbridge/README.md#limits-for-a-slow-answer)).

## UDP: refresh lines

portbridge binds one socket per UDP client and logs one `connect` line when it
opens. A session stays open while the sensor keeps replying, so a SIP scanner
can hold one `via_port` for hours, and a sensor event from late in the session
finds its `connect` line far outside any tight window. Measured 2026-11-30:
dionaea UDP events in the last 24 hours, 61,565 attributed and 49,722 not, and
a 10-event sample found 0 of 10 portbridge lines within 120 s, while every one
of them had 1 to 4 lines on the same `via_port` and target inside 72 h.

portbridge therefore also writes a `refresh` line (same record shape,
`"event":"refresh"`, no `os`) to `CONN_LOG_UDP`
(`/logs/portbridge/portbridge-udp.json`) for the first datagram that arrives at
least `UDP_REFRESH_LOG_SECONDS` (default 30, 0 disables) after the session's
last line. Volume is bounded per session (two lines a minute at most), not per
datagram. The file is separate from `portbridge.json` on purpose: that one is
shipped to Elasticsearch and counted as connections, and refreshes are
bookkeeping for the join. It rotates at `LOG_MAX_BYTES` like the main log and is
pruned by `portbridge-log-maintenance.sh` (`portbridge*.json.*`).

The enrichment worker (`viamap.rs`) reads both files. A `refresh` line extends
the session entry it belongs to (same client, `via_port` and target, within five
minutes of its last line) instead of adding one, so a long session cannot push
other connections out of the per-port history; an event late in the session then
joins to it. Observed live on 2026-11-30 after the deploy: refresh lines arrive
at about two a minute per active SIP session.

Old UDP stays unrecoverable. Sessions that were already long-lived before the
change have no refresh lines, and nothing before 2026-11-30 can be
reconstructed from `connect` lines alone without guessing between clients.

## What a document carries

| Field | Meaning |
|---|---|
| `source.ip` | the client, promoted by `geoip-honeypot` from the rewritten sensor field |
| `honeypot.fleet_peer` | the tunnel address the sensor saw (`10.8.0.1`). Same field #3560's promotion writes |
| `honeypot.tunnel_attribution` | `portbridge`, `ambiguous` or `unmatched`. Absent on events that never went through the tunnel |
| `honeypot.tunnel_attribution_by` | `backfill` when `scripts/backfill-tunnel-attribution.py` named the client later. Absent when the worker did it at ingest |
| `honeypot.wire_community_id` | #4075: portbridge's `community_id` for the attributed connection (client address and port to the public address and port), the flow key every other family carries. Written only for an attributed join, and for a sensor that logs the client's real address and source port when exactly one portbridge dial from that address and port fits (6 h window, no rival flow). `geoip-honeypot` copies it to `network.community_id` |
| `honeypot.wire_src_port` | #4075: the client's real source port (the sensor saw the relay's) |

Count the outcomes:

```sh
docker exec hp-elasticsearch curl -s 'http://localhost:9200/honeypot-v2-*/_search?size=0' \
  -H content-type:application/json -d '{"query":{"range":{"@timestamp":{"gte":"now-1h"}}},
  "aggs":{"s":{"terms":{"field":"event.sensor"},"aggs":{"a":{"terms":{"field":"honeypot.tunnel_attribution"}}}}}}'
```

The worker logs the same counts every 30 s, per source, along with whether it
can read the log:

```
ip-enrichment: tunnel-peer join stats source=cowrie ... attributed=.. ambiguous=.. unmatched=.. portbridge_readable=true
```

If it can't read the log, it also logs one error line naming the path and the
`errno` (`cannot read the portbridge log`).

## Zeek records: `zeek` and `zeek-proxy`

Zeek watches the tunnel, so a forwarded connection is `10.8.0.1 -> 10.8.0.2`
there and the ingest pipeline drops the fleet address from `source.ip`. The
loop in `backend-service/src/zeek_proxy_attribution.rs` joins those records back
to portbridge. It reads `zeek-proxy-v1-*` and `zeek-v1-*` (it used to read only
the first) and selects on `zeek.id.orig_h` = the tunnel peer, because
`source.ip` is no longer there to select on.

| Record | Rule |
|---|---|
| `conn` | the tunnel-side tuple: `source.port` = `via_port`, `destination.port` = the dialled target, same transport (a `community_id_relayed` key when Zeek computed one). A dial matches from 30 s before the flow's start (`zeek.ts`) to 3 s after it; the newest wins |
| any other Zeek log of a connection (ssh, http, ntlm, sip, files...) | inherits from the `conn` record with the same `uid` (`zeek.conn_uids[0]` for files), once that one is attributed |
| nothing to join on, or no dial | left alone, then marked `network.relay_unresolved` after 30 minutes so it stops being a candidate |

It writes `source.ip` (the attacker), `source.ip_recovered: portbridge-join`,
`network.relay_ip` (the tunnel peer, which also stops the pipeline from
re-deriving `source.ip`; `_update` re-runs `geoip-honeypot`) and
`network.community_id_attacker`.

Why it resolved nothing before: the portbridge lookup had no time bound. The
same `community_id_relayed` key (one tunnel-side port and target) is dialled
many times over portbridge's history, so the 4,000-hit page filled with old
dials and the right one was not in it (`resolved=0 deferred=500` every pass).
The lookup is now bounded to the batch's window and newest-first, and the
dial window went from six hours to seconds, so a flow whose own dial is missing
stays unattributed instead of being given to whoever used the port hours
earlier. Updates go out in `_bulk` (2,000 flows a pass).

Not recoverable from portbridge: UDP flows that began inside a session that was
already open (only the session's first datagram writes a line to the Elasticsearch
log; the refresh lines are read by the enrichment worker only), and flows that
never went through portbridge (Traefik-routed HTTP honeypots, whose client is
in the Traefik log).

### Backfill of Zeek records

The backfills run in a throwaway container on the `apiary-es` network, with the
admin login (`scripts/es_login.py`). As root on the homeserver, in a checkout:

```sh
es=(--network apiary-es -v "$PWD/scripts:/s:ro"
  -v /etc/apiary/es-clients/apiary-admin.curlrc:/rc:ro -v /etc/apiary/es-ca.crt:/ca.crt:ro
  -e ES_URL=https://elasticsearch:9200 -e ES_CURL_CONFIG=/rc -e ES_CA_CERT=/ca.crt)
```

`scripts/backfill-zeek-tunnel-attribution.py`, same rule, window by window
(one hour at a time), `_bulk` updates with a rate limit. `portbridge-v2` begins
2026-11-10, so nothing earlier has a dial to join.

```sh
docker run --rm "${es[@]}" python:3-alpine \
  python /s/backfill-zeek-tunnel-attribution.py --es https://elasticsearch:9200 --since 2026-11-10            # dry run
docker run --rm "${es[@]}" python:3-alpine \
  python /s/backfill-zeek-tunnel-attribution.py --es https://elasticsearch:9200 --since 2026-11-10 --apply --rps 1500
```

It only touches records with no `source.ip`, `network.relay_ip` or
`network.relay_unresolved`, so a re-run does nothing and it never fights the
live loop.

## Fleet-internal traffic on source health

"No source address" mixed attackers whose address was not recovered with the
fleet's own traffic: our VPS and homeserver (DNS, NTP, ICMP, 443/80), health
checks, link-local, and the operator UIs the VPS gateways reach through the
tunnel. On 2026-11-30, 700,830 events in 24 hours had no `source.ip`;
291,399 of them were the fleet's own.

Source health now counts them on their own line (`fleet_internal_24h`) and the
unattributed figure is what is left. A record is fleet-internal when:

- `zeek.id.orig_h` is one of ours: `HONEYPOT_SELF_IPS` (the maintained list, the
  tunnel peer excluded) plus the homeserver's tunnel address, or link-local or
  loopback;
- a sensor kept one of ours as `honeypot.fleet_peer`; or
- it came from the tunnel peer to a port only the fleet's services use
  (`HONEYPOT_FLEET_SERVICE_PORTS`, default 19500 8899 19601 19091 19636 19080
  19092 18080 3552 7946).

The tunnel peer alone is not fleet-internal: that is a forwarded attacker.

## Runbook

Nothing here has been applied. Run these steps in this order.

### 1. Make the log readable (homeserver host)

```sh
ssh homeserver
sudo cp /etc/fstab /etc/fstab.bak-3573
# drop default_permissions from the read-only VPS log mounts
sudo sed -i -E '/[[:space:]]fuse\.sshfs[[:space:]]/ { s/,default_permissions//; s/default_permissions,// }' /etc/fstab
grep fuse.sshfs /etc/fstab            # no default_permissions left
sudo systemctl daemon-reload
for d in portbridge suricata zeek zeek-extract huginn traefik; do
  sudo umount /var/dockge/stacks/apiary/logs/$d && sudo mount /var/dockge/stacks/apiary/logs/$d
done
sudo setpriv --reuid=65534 --regid=65534 --clear-groups head -c1 \
  /opt/stacks/apiary/logs/portbridge/portbridge.json && echo readable
```

`install-homeserver.sh` (step `sshfs-mounts`) now writes the entries without
the option, rewrites old entries, and fails if uid 65534 can't read the log.
A rebuild can't bring the regression back unnoticed.

Containers that bind-mount `/opt/stacks/apiary/logs` keep the old mount
underneath them until they are recreated. Step 2 recreates the enrichment
worker. Filebeat and pcap-sync also read these mounts, so force
`elk_filebeat` and `elk_pcap-sync` too (`docker service update --force`).

### 2. Deploy the worker

This is a backend change: follow [BACKEND-DEPLOY.md](BACKEND-DEPLOY.md). The
new worker is the service `backend-workers_enrichment`.

Verify:

```sh
docker exec "$(docker ps -qf name=backend-workers_enrichment)" head -c1 /logs/portbridge/portbridge.json && echo
docker service logs --since 2m backend-workers_enrichment 2>&1 | grep 'join stats' | tail
# attributed > 0 for cowrie/dionaea, portbridge_readable=true
```

Then check in Elasticsearch, on documents indexed after the deploy, that
`source.ip` is present and `honeypot.tunnel_attribution` is `portbridge`. Use
the aggregation above with `now-15m`.

The worker starts each source at its persisted offset. Lines written while
the log was unreadable were already shipped unattributed, so the backfill
covers them.

### 3. Backfill (after step 2 is verified)

With the `es` options of "Backfill of Zeek records" above:

```sh
cd /opt/stacks/apiary   # repo checkout on the homeserver
docker run --rm "${es[@]}" python:3-alpine \
  python /s/backfill-tunnel-attribution.py                # dry run, read-only
docker run --rm "${es[@]}" python:3-alpine \
  python /s/backfill-tunnel-attribution.py --apply --mark-unattributed --save-before /out/before.ndjson
```

`/out` is a directory you mount for it (`-v <dir>:/out`): the file holds every
changed document as it was, visitor addresses included, so keep it at 0600 and
delete it when the result is checked.

The dry run prints one row per sensor with every outcome. `--apply` writes in
batches of 500 through `_update_by_query` on each document's backing index,
with `pipeline=geoip-honeypot`. Each field is written only while it still holds
the tunnel value and only while `source.ip` is absent, so a re-run is a no-op.
`honeypot.tunnel_attribution` is replaced when it is absent or `unmatched` (the
label the live worker leaves on a line it could not join), so a document the
backfill attributes ends as `portbridge`; `ambiguous` is never overwritten.
`--since` and `--until` restrict by `@timestamp`, and `--sensor` restricts by
sensor. Expect two full scans of the unattributed documents plus one of
`portbridge-v2`. At this size it takes tens of minutes, plus the writes.

Verify afterwards:

```sh
docker exec hp-elasticsearch curl -s 'http://localhost:9200/honeypot-v2-*/_count' \
  -H content-type:application/json -d '{"query":{"bool":{"must_not":[{"exists":{"field":"source.ip"}}]}}}'
```

The remainder should be about the dry run's non-attributed total. It breaks
down by `honeypot.tunnel_attribution` (ambiguous / unmatched) plus loopback
healthchecks and `other`.

Geo/ASN on dionaea incident documents follows `source.ip` once #3560's
pipeline change (`geoip` on the promoted address) is deployed. Until then those
documents get `source.ip` but no geo, the same as at ingest today.

### Rollback

The worker change is additive. Redeploying the previous image restores the old
join, and the fstab backup restores the mount options. The backfill only adds
fields and fills `source.ip`. What it wrote carries
`honeypot.tunnel_attribution_by: backfill`, and `--restore <file>` puts the
documents of a `--save-before` file back as they were.

## What cannot be recovered

- Documents from before `portbridge-v2` begins (its first dial is 2026-09-24
  22:16 UTC). portbridge's own rotated logs on the VPS are pruned after about 3
  days, so nothing older exists anywhere. They come out as `no_coverage`.
- Windows where `portbridge-v2` has gaps (Filebeat outages). These also come
  out as `no_coverage`.
- Loopback documents. These are the sensors' own healthchecks (#1677), not
  attackers, and stay that way.
