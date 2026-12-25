# Persona design: outbound policy, host naming, and placement

[← back to README](../README.md)

Two related pieces of persona design that were implicit rather than
documented decisions: whether a honeypot may reach the internet outbound,
and how to name/place a honeypot host so it doesn't look staged. T-Pot's
own upstream README calls both out by name (its `README.md` line 296 for
outbound; the "where to place a honeypot" guidance for siting). That line
number refers to T-Pot's own repository, not to this repo's `README.md`, which
is ~135 lines; it was recorded from an unpinned upstream read and could not be
re-verified during this reconciliation, so treat the line number as a pointer
to look up rather than a stable citation. This repo already does
deep, source-verified realism work for Windows personas
([#91](https://github.com/Xore/APIARY/issues/91)/[#94](https://github.com/Xore/APIARY/issues/94)/[#96](https://github.com/Xore/APIARY/issues/96))
and has a full fictional-organization inventory
([`personas/README.md`](personas/README.md)) — this doc is the short
practical guide those didn't cover.

## 1. Outbound network policy

**Decision: outbound is allowed by default, per honeypot, unless that
honeypot has no design reason to need it.** This matches what this stack
already did before this doc existed — no *decoy's* per-stack network has ever
set `internal: true`, and it needs not: a sensor has to be reachable to be
attacked. (Scoped deliberately: three `arcane/home/` stacks do mark a network
`internal: true` — `honeypot-keycloak`'s `keycloak-data`,
`honeypot-dashboard`'s `oidc-session`, and `honeypot-elk`'s
`honeypot-llm-data` — but all three are management-plane networks for services
that want no egress, not sensor networks. The same unscoped sentence is repeated
as a comment in `honeypot-cowrie/compose.yml`'s `networks:` block.) It also
mirrors T-Pot's own stated reasoning: "For some
honeypots to reach full functionality (i.e. Cowrie or Log4Pot) outgoing
connections are necessary as well, in order for them to download the
attacker's malware."

The tradeoff is real in both directions:

- **Allowed** — the honeypot captures the attacker's *actual* malware
  sample, not just the download attempt. Cowrie's fake shell really
  executes `wget`/`curl`/`tftp` when an attacker's session runs them; a
  captured sample is strictly more valuable than a logged command line.
- **Air-gapped** — the honeypot cannot become a relay for a live fetch of
  attacker-controlled content, even briefly, and cannot itself become an
  unwitting participant in whatever that fetch triggers (a second-stage
  payload reaching back out, a DDoS reflector setup, anything the sample
  itself does once it lands). Strictly safer, at the cost of never seeing
  the payload.

| Honeypot | Outbound | Why |
|---|---|---|
| Cowrie | Allowed (flag: `COWRIE_AIR_GAPPED`, default `false`) | The one sensor in this stack designed around capturing attacker-fetched malware — its whole SSH/Telnet fake-shell premise is attackers running `wget`/`curl`/`tftp` against real URLs. See `Xore-Inc/apiary-sensors:addons/cowrie/stack.yml`. |
| Dionaea | Allowed (flag: `DIONAEA_AIR_GAPPED`, default `false`) | Same tradeoff as Cowrie (#269/#538): captures shellcode/binaries pushed *to* it over SMB/FTP/TFTP/etc, which both ship enabled by default — this is the attacker's actual malware sample, not just the exploit attempt. See `Xore-Inc/apiary-sensors:addons/dionaea/stack.yml`. With the switch on, `tftp-relay` still forwards inbound requests. |
| Tanner/Snare | Allowed (flag: `TANNER_AIR_GAPPED`, default `false`) | Same tradeoff as Cowrie and Dionaea: the rfi emulator fetches the payload an attacker names, capturing it instead of just the attempt. `tanner` leaves through the `local` network of `Xore-Inc/apiary-sensors:addons/tanner/stack.yml`; the containers the emulators start run in a VM (`ops/emulator-vm`). |
| Canarytokens | Allowed (`canarytokens_net`; no air-gap flag exists) | **A different deception category, not a capture-vs-safety call.** This stack is a honeytoken *platform* — it plants fake documents, credentials and DNS names that alert when touched — not a sensor that fetches attacker-supplied content. Its reachability is the product: #1487 made the switchboard's HTTP channel publicly reachable through the VPS precisely so dashboard-created file/doc tokens fire when opened outside our own network, and that stack's compose file is explicit that "inert (internal-only) tokens don't serve it." The tradeoff argued above therefore does not transfer to it, in either direction. Note the asymmetry with the `internal: true` rule below: `internal` removes the *outbound* route, so it would not by itself break the VPS's inbound bridge — whether it is safe on `canarytokens_net` is undecided in-repo. Don't assume either way. |
| Everything else (Conpot personas, DNP3, HTTP/API honeypot, multipot, dicompot, dns-honeypot, citrix-honeypot, cisco-asa-honeypot, rdp-honeypot, sonicwall-sma, endlessh, beelzebub, hellpot, elasticpot, galah, sentrypeer, mailoney) | Allowed, no design reason either way | None of these protocols involve the honeypot fetching attacker-supplied URLs — outbound access is unused in the intended interaction, just never explicitly closed off. An operator who wants maximum containment can set `internal: true` directly on that sensor's network in its compose file without losing anything these honeypots actually rely on. |
| `yara-scanner` (not a honeypot — offline payload analysis) | Blocked (`network_mode: none`) | Already air-gapped; scans captured files at rest, never needs network access at all. The one existing precedent this decision extends. |

Cowrie, Dionaea and Tanner/Snare each have a switch, in
`/etc/apiary/homeserver-sensor-egress.conf` on the sensor host. All three are
`false` by default. With `true` the sensor still answers, and nothing its tasks
start can reach the internet, another host or the sensor host itself.
`apiary-sensor-egress` puts a reject rule inside each task's network namespace
([`sensor-egress-guard.sh`](../ops/firewall/sensor-egress-guard.sh), #5411),
so it holds even if the sensor's own configuration changes. Replies, the
sensor's own overlay networks and the logs are not affected. Change the file,
then:

```bash
sudo systemctl restart apiary-sensor-egress
sudo /usr/local/libexec/apiary-sensor-egress-guard status /etc/apiary/homeserver-sensor-egress.conf
```

`status` lists every switch and each task as `open` or `closed`, and exits 1
when a switched-on sensor is not closed. Two limits: a task that has just
started has its way out until the watcher has set the rule, and a task started
while the watcher is down keeps it (the unit alarm reports that). A sensor that
cannot fetch any more behaves differently to a visitor, so switch one on only
when containment matters more than the capture.

## 2. Host naming, banners, and network placement

T-Pot's README frames *where* and *how* a honeypot should look: place it
"where you suspect intruders," and saturate a single interface rather than
scattering honeypots across random boxes. This stack's placement decision
is already made and is different in kind from T-Pot's freeform guidance,
not a gap: every sensor binds `HP_BIND` (the WireGuard tunnel interface)
and is reached exclusively through the VPS — see
[`docs/CGNAT-DEPLOYMENT.md`](CGNAT-DEPLOYMENT.md) for the full topology and
[`docs/honeypot-network-isolation.md`](honeypot-network-isolation.md) for
why the VPS/home split *is* the isolation boundary here. There is no "which
subnet" decision left to make per sensor the way there is on a single flat
LAN — every sensor already saturates the one interface an attacker can
reach (the VPS's public IP), by construction.

What's still genuinely per-sensor, and worth being deliberate about:

**Host naming and banners.** Every persona in
[`Xore-Inc/apiary-sensors:personas/personas.json`](https://github.com/Xore-Inc/apiary-sensors/blob/main/personas/personas.json) already carries a
fictional `organization`/`site_id`/`asset_id`/hostname — see
[`personas/README.md`](personas/README.md)'s table for the full
inventory (NexusAI Research GmbH's GPU inference node, Meridian Retail
Systems' legacy integration server, Rheinwerk Municipal Water's PLCs, and
so on). Keep new personas consistent with that pattern rather than
inventing an unrelated naming scheme:

- One fictional organization per plausible "estate" of related services,
  not one organization per honeypot — `nexusai-core`, `nexusai-edge`, and
  `nexusai-platform` are three different sensors under the same fictional
  company, matching how a real org's exposed surface looks (mail/db/cache
  next to a public doc site next to an API gateway), not three unrelated
  strangers who happen to share a subnet.
- Match the banner/version string to something a real deployment would
  actually run and *keep running slightly behind current* — real
  production systems lag patches; an OpenSSH banner one or two point
  releases behind latest reads as authentic, `HEAD`-fresh reads as staged.
  `cowrie.cfg`'s `version = SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13` is
  the existing example to match, not a one-off.
- Hostnames should describe a role, not the honeypot's real purpose —
  `gpu01` (Cowrie's `COWRIE_HOSTNAME`), not `cowrie-honeypot-1`.
- Never reuse a real organization's name, clone a real site, or seed real
  credentials/customer data — `docs/personas/README.md`'s own stated rule, and
  the one non-negotiable constraint on all of the above.

**Placement (protocol/persona to sensor mapping).** Match a persona's
claimed role to a protocol an attacker would actually expect that role to
expose — a "GPU inference node" persona on Cowrie's SSH/Telnet surface is
plausible; the same persona claim on a DNP3 sensor (industrial control,
not a general-purpose compute host) would read as staged the moment an
attacker cross-references what the org is supposed to do.
[`docs/SENSORS.md`](SENSORS.md) has the full sensor-to-protocol table if
you're deciding where a new persona belongs.

**Background noise.** Ambient traffic (DNS lookups, NTP syncs, low-rate
outbound chatter) makes a host look occupied rather than dead-silent —
researched and deliberately left unbuilt here
([#71](https://github.com/Xore/APIARY/issues/71); the old technique
reference doc was removed with #1662's stale-doc sweep after its tooling
never landed).
