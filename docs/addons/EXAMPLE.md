# Sensor add-ons: the example, end to end (#4112)

A sensor add-on is one manifest, `addons/<name>/addon.yaml`, checked against
`addons/schema/addon.schema.json`. `scripts/apiary addon` renders it into every file a
sensor touches today ([INVENTORY.md](INVENTORY.md) lists them) and checks that each of
those items has exactly one owner. Everything here edits repository files only; going
live is a separate, coordinated deploy (last section).

The worked example is `addons/example-banner/addon.yaml`: a made-up TCP banner decoy
(public tcp 8023, PROXY protocol, read raw, with a persona). It has `status: example`, so
CI validates and renders it but it is never deployed, and its image digest is a
placeholder.

## Status and ownership

| status | who owns the deployed items | what render writes |
|---|---|---|
| `example` | nobody: never deployed | `addons/<name>/generated/*`, one file per generator |
| `pilot` | the hand-written files on `main`; the manifest must render the same (`parity`) | its row in `addons/catalog.json` |
| `enabled` | the manifest | `swarm/stacks/<stack>/stack.yml` (whole file, GENERATED header), the GENERATED regions, its catalog row |
| `disabled` | nobody: uninstalled | its catalog row with `active: false` (the indexed history still renders) |

"Deployed items" are: the stack file, the portbridge `RULES` token, the VPS firewall port,
the homeserver guard row, the Filebeat path (raw read) and the persona processor. Two
more are checked but stay code: the enrichment roster entry in `ip_enrichment/mod.rs`
(tunnel-join sensors) and the `EXPOSURE` row in `topology.rs`.

A pilot's manifest names the image repository only (`image.ref` without a digest). The pin
stays in the stack file, so the re-pin flow (one commit per Containers run touching
`swarm/stacks/*/stack.yml`) does not have to edit two places. At the cutover `enable
--adopt` copies the digest into the manifest and the stack file becomes generated; from
then on the manifest owns the pin (decided 2026-12-18) and re-pins go through `repin`
(below).

## 1. Scaffold

```sh
scripts/apiary addon new example-banner
```

This copies `addons/_template/addon.yaml` with the name filled in and `status: example`.
Its ports are `0` and its texts `TODO`, so `validate` fails until they are filled in.

## 2. Fill in the manifest

The sections, in `addons/example-banner/addon.yaml` order:

- `name`: the `event.sensor` / `honeypot.sensor` value of every document.
- `image.ref` pinned by digest (from the Containers workflow's image-digest manifest),
  `image.source` the build context.
- `stack`: stack name `sensor-<x>`, service name, a free `/24` in `10.200.0.0/16`, the
  rationale `header`, environment (no `*PASSWORD`/`*TOKEN`/`*SECRET`/`*API_KEY` names:
  secrets are Swarm secrets), extra volumes (long syntax), hardening (`read_only`,
  `cap_drop`, `user`, `no_new_privileges`), the healthcheck, CPU/memory limits and the
  pause reason. Placement (`node.labels.sensor == true`), the restart/update/rollback
  policy (stop-first: host-mode ports) and the log and init-marker binds are fixed.
- `ports[]`: `public` (VPS), `host` (homeserver, what portbridge dials), `container`, and
  `attribution`: `proxy-protocol` when the sensor parses a PROXY header (the RULES token
  gets `:pp`), `tunnel-join` when it does not. A port only the VPS itself dials over the
  hub (hellpot's and galah's Traefik listeners, tanner's web UI) has neither `public` nor
  `attribution`: it gets a guard row, no RULES token and no firewall port.
- `logs`: the directory under `/opt/stacks/apiary/logs` and the file name.
- `ingest`: `read_from: raw` (Filebeat tails `logs.dir`) or `enriched` (the enrichment
  worker writes `/logs/enriched/<name>.json`; a tunnel-join sensor needs this), `index`
  (`honeypot-v2`, or `custom`, below) and an optional `persona`.
- `enrichment.roster`: `none` for a raw read, else the roster function (`enrich_line`).
  The conpot personas have no roster line of their own: the roster adds every `conpot-*`
  log directory it finds, and the check knows that.
- `dashboard`: the sensor page entry, served by the backend to the sensor
  and event pages (`GET /api/v1/sensors/catalog`), with measures as data (`eq`, `has`,
  `type_in`, `equals`).

Fields only some sensors need, all under `stack`: `entrypoint` / `command`, `configs` with
`config_files` (versioned external configs, cowrie), `named_volumes` (sentrypeer),
`extra_networks` (galah joins the broker's overlay), `attachable` (snare),
`update_monitor` (120 s for the conpot healthcheck), and `pause: unit|never`.

A sensor made of several services (dionaea with its TFTP relay, tanner, canarytokens)
carries its whole stack in `stack.compose` instead of the single-service fields. Its `x-`
blocks hold YAML anchors and are not rendered. Each service's image follows the same digest
ownership as `image.ref`, and `repin` moves all of them.

`ingest.read_from: none` is for a sensor that ships no events itself (snare: tanner records
its requests); it has no dashboard entry. `ingest.streams` names a second log with its own
hand-written Filebeat input (dionaea's incident stream): checked, not generated, and not
part of the golden test.

## 3. Validate and render

```sh
scripts/apiary addon validate example-banner
scripts/apiary addon render
```

`validate` runs the schema, then the rules the schema cannot express: a pilot without a
digest and every other status with one, raw read without a roster function and enriched
read with one, no name/stack/subnet/host port/public port claimed twice (across add-ons
and against the hand-written stacks), then the ownership table of every pilot and enabled
add-on. `render` writes, for the example:

| file under `addons/example-banner/generated/` | generator |
|---|---|
| `stack.yml` | the Swarm stack |
| `portbridge-rules.txt` | the `RULES` token: `tcp:8023:10.8.0.2:19623:pp` |
| `firewall-ports.txt` | the VPS firewall port |
| `guard-rows.txt` | the homeserver guard row |
| `filebeat.yml` | the `honeypot-json` path and the persona `add_fields` processor |
| `ingest-route.json` | the index, default pipeline, ILM policy and read path |
| `catalog-entry.json` | the dashboard catalog row |

plus `index-template.json` and `ingest-pipeline.json` for a custom index. CI runs
`scripts/apiary addon check`, which fails when any generated file is out of date.

## 4. Install into the repo (`enable`)

For a real sensor (status `disabled` once its image exists; `example` is refused):

```sh
scripts/apiary addon enable example-banner --dry-run   # the diff, nothing written
scripts/apiary addon enable example-banner
```

`enable` flips the status to `enabled` and edits, in place:

- the stack file, `swarm/stacks/<stack>/stack.yml`: written whole, with the GENERATED header;
- `vps/docker-compose.yml` and its live copy, `swarm/stacks/vps-portbridge/stack.yml`:
  appends the token to `RULES` (refuses when the public port is already mapped differently);
- `vps/honeypot-firewall.sh`: inserts the port in numeric position;
- the guard list: the `apiary-addon:guard-rows` region at the end of the file;
- `filebeat.yml`: the `apiary-addon:filebeat-paths` region before `/logs/enriched/*.json`
  and the `apiary-addon:filebeat-personas` region at the top of `processors:`. The elk
  stack mounts the file as an immutable Swarm config, so the same edit goes into
  `swarm/stacks/elk/configs/filebeat.yml` and `elk_filebeat_config_vN` moves to the next N.
  Record it with `scripts/check-swarm-stacks.py --record-configs`; CI fails when a config's
  file changes under a name that already exists;
- `addons/catalog.json`.

Regions are created when the first add-on needs them and removed when the last one goes,
so an install followed by an uninstall restores every byte. Add the `EXPOSURE` row in
`topology.rs` by hand (code); `validate` names it when it is missing. Record golden
fixtures (below) before the PR. `scripts/check-swarm-stacks.py --record-configs`
records the new config version and passes on the result.

## 5. Uninstall (`disable`)

```sh
scripts/apiary addon disable example-banner
```

Removes the stack file (a `README.md` next to it stays), the RULES token, the firewall port
(unless another token still uses it) and the region rows, and sets `status: disabled`.
It never touches the sensor's log directory or anything indexed: the documents stay in
`honeypot-v2-*` for their retention, and the catalog keeps the row with `active: false`
so the dashboard can still render them. The roster entry and the `EXPOSURE` row are code;
they stay until a backend change removes them (an idle roster entry costs nothing).
`enable` again renders the same bytes as the first install; only a re-added RULES token
lands at the end of the string (portbridge opens one listener per token, order carries
no meaning).

## Re-pins

Once an add-on is `enabled`, its stack file is generated: a hand edit of its `image:` line
makes `check` (and CI) fail with a pointer here. Re-pin the manifest instead, from the
`image-digests` artifact of the Containers run for the commit being pinned
([CI-CD.md](../CI-CD.md), "The digest manifest"):

```sh
gh run download <run-id> -n image-digests
scripts/apiary addon repin --digests image-digests.json --dry-run   # what would move
scripts/apiary addon repin --digests image-digests.json             # every add-on, or name some
scripts/apiary addon repin endlessh --ref ghcr.io/xore-inc/honeypot-endlessh-honeypot@sha256:...
```

`repin` rewrites `image.ref` in each manifest whose repository is in the list and
re-renders, so the manifest and the generated stack file change in the same commit.
A `--ref` must be a digest-pinned ref of the add-on's own repository. Pilots are skipped:
until their cutover the pin is still the hand-written stack file's, re-pinned there as
before. Commit the result together with the hand re-pins of the stacks that are not
add-ons yet.

## Parity (pilots)

```sh
scripts/apiary addon parity          # stack + every item, one owner each
scripts/apiary addon parity --against origin/main  # what would change in the deployed specs
addons/tests/test_golden.sh          # the ingest half, real Filebeat and Elasticsearch
scripts/apiary addon render --out /tmp/cutover   # what the cutover would write
```

- **Stack.** The manifest's rendering must be YAML-equal to the hand-written stack file
  (same service spec, network and deploy config; comments aside). The image comes from
  the stack file, so a re-pin cannot break it.
- **Items.** The ownership table: the RULES token, firewall port and guard row exist
  exactly once, outside any GENERATED region; a raw-read sensor's path is tailed exactly
  once and it is not in the roster; an enriched sensor's raw path is never tailed and its
  roster entry matches; the persona processor (if any) exists once; the `EXPOSURE` row
  matches the ports and PROXY flag; the catalog has one row.
- **Documents.** `addons/<name>/golden/logs/` holds redacted sample lines exactly as
  Filebeat reads them. `test_golden.sh` runs the pinned Filebeat image of the elk stack and
  the `geoip-honeypot` pipeline (`_simulate` on a throwaway Elasticsearch, the pipeline
  bodies extracted from `elasticsearch-setup.sh`) twice: with the repo's `filebeat.yml`
  and with the cutover preview. Both must be byte-equal to the committed
  `filebeat.ndjson` and `expected.ndjson` (per-run fields such as the read time and inode
  are normalised).
- **Fixtures are redacted.** `scripts/tests/test_4112_addons.py` fails on an IPv4 address
  outside the documentation ranges (plus the WireGuard hub `10.8.0.0/24`) or a domain
  outside `*.example`/`*.local`/`*.invalid` in any golden file. The mailoney set includes
  an AUTH PLAIN login with a placeholder password and a message whose `.eml` body sits in
  `golden/mail/` with its CRLF line ends (`golden/.gitattributes`); the test checks the
  event's size and preview against it.

CI rows (`quality.yml`): "Sensor add-ons, manifests and ownership (#4112)" runs `check`,
`parity` and the pytest file (invalid manifests, one-owner violations, the
uninstall/reinstall cycle on a scratch copy of the repo, the redaction checks); "Sensor
add-ons, golden ingest parity (#4112)" runs `test_golden.sh`.

## Cutover of a pilot (repo side)

```sh
scripts/apiary addon enable endlessh mailoney dns-honeypot --adopt
```

Ownership moves from the hand-written files to the manifest: the digest moves into
`image.ref`, the stack file is regenerated (YAML-equal, so the service spec does not
change), the hand-kept guard row and Filebeat path are removed and the same lines appear
in the GENERATED regions, and the RULES token and firewall port stay where they are.
`render --out` shows the result for all pilots without touching the tree; the tests prove
it is a no-op on every deployed value. Adopt a batch in one command: `filebeat.yml` then
gets one new config version instead of one per sensor.

## Going live

Merging a cutover changes deployed files, so it is a coordinated deploy with a LOG line,
owned together with whoever owns the Swarm stacks at the time:

1. Guard list: install the new list as `/etc/apiary/homeserver-swarm-host-ports.txt`, with a
   backup of the old one. A cutover leaves the rows the same (compare them without the
   comments), so the loaded rules stay right and nothing restarts. When rows changed, also
   run `systemctl restart home-swarm-host-guard`; the ports are unguarded for about a
   second, and a LAN probe of a new port must be dropped afterwards.
2. Stacks: `ops/swarm/stackctl.py deploy <stack>` for each adopted stack. Expect no task
   restart: the spec is unchanged, so the task id stays the same.
3. Filebeat, only when `filebeat.yml` changed: `ops/swarm/stackctl.py deploy elk` creates
   the new `elk_filebeat_config_vN` and replaces the `elk_filebeat` task (stop-first, one
   registry reader); it returns after about two and a half minutes. The other elk services keep their tasks. The path set is unchanged
   and the registry keeps its offsets, so no line is re-read.
4. Verify on documents indexed after the deploy: a probe through the VPS lands in
   `honeypot-v2-*` with the prober's address in `honeypot.src_ip` and the fields of the
   golden documents.

A new (non-pilot) add-on also needs `stackctl deploy vps-portbridge` for its RULES token
and the VPS firewall script for its port.

## Custom index

`ingest.index: custom` with an `ingest.custom` block (index family `<name>-vN`, logset,
template priority, ILM policy, mappings, extra processors) renders an index template
(`index.default_pipeline` set), an ingest pipeline that also sets `event.sensor`, and a
Filebeat input plus its `output.elasticsearch.indices` rule. `enable` refuses it until
`elasticsearch-setup.sh` installs add-on templates (phase 2); the dionaea incident stream
is the first candidate.
