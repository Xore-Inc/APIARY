# Sandbox network modes (#4102 phase 3)

Every run of the Linux sandbox and of CAPE picks one network mode. The mode is a run option
(run dialog, Network step), validated on the server, recorded with the run and shown in the
report's options popover. This page is the per-mode isolation guarantee, how to re-verify it,
and the kill-switch runbook.

**The rule above every other rule: live malware must never reach the LAN, WireGuard, Docker
networks or any of our services in any mode, the internet modes included.** A mode that cannot
prove that is shipped disabled, with the reason, and stays refused.

## The modes

| Mode | What the guest sees | Egress |
|---|---|---|
| `isolated` (default) | INetSim at the gateway address answers DNS, HTTP(S), SMTP, FTP, IRC | none |
| `fakenet` | INetSim with every service plus a catch-all: any address and any port answers | none |
| `mitm` | `isolated` plus mitmproxy: the guest's HTTP(S) on 80/443/8080/8443 is decrypted | none |
| `tor` | a dedicated Tor client; DNS and TCP only; exit country selectable | Tor relays only |
| `guarded` | the real internet through one guarded path; optional TLS interception (`tls_intercept`) | guarded only |
| `proxy` | a VPN or proxy you configure | provider only; ships disabled |

**Fake net is an INetSim profile, not FakeNet-NG.** FakeNet-NG is Windows-first (its Linux
support needs NFQUEUE and iptables), and everything it adds on top of INetSim is a catch-all
that answers any address and any port. That is an nft redirect in the gateway namespace plus
INetSim's own dummy TCP/UDP services, which is what the profile is. INetSim's `redirect`
feature would need NET_ADMIN and iptables inside the container; the redirect is applied from
the host instead (`sandbox/netgw/netgw.py`, `render_gateway`).

## How it is built

One gateway per detonation bridge (`virbr-hpsbx` for the Linux sandbox, `virbr-cape` for CAPE, `virbr-sandbox` for the Windows sandbox, netgw profile `windows`: gateway 10.10.10.1, the long-running INetSim of `honeypot-windows-gateway.service` is stopped while a run's gateway holds the address and restarted afterwards).
The guest's only neighbour on the bridge is a container on an internal macvlan at the gateway
address (198.18.0.1 on the Linux bridge, 10.40.50.2 on the CAPE bridge). What that container
does with the guest's packets is the mode. The host still drops everything the bridge sends to
a host socket, as before (`linux-isolation.sh`, `bridge-isolation.sh`).

```
guest ── virbr-* ── macvlan ─┬─ gateway namespace: nft table inet sbx_gw  (layer 1)
                             │   INetSim | mitmproxy | Tor | dnsmasq (logged resolver)
                             └─ eth: br-sbxegr (198.19.0.0/24) ── host guard table (layer 2) ── ens9f0
```

Layers, so one failing layer is not a breach:

1. **Gateway namespace** (`nft` table `inet sbx_gw`, applied from the host with `nsenter`; the
   containers carry no NET_ADMIN): anti-spoof (only the guest's own address is accepted), IPv6
   dropped, and in the real-network modes private addresses, our own addresses and the abuse
   ports dropped before any redirect or forward; rate limits; DNS redirected to the logged
   resolver; the guest can reach only an explicit list of gateway ports.
2. **Host egress guard** (`inet honeypot_sandbox_egress`, priority -300, loaded at boot by
   `honeypot-sandbox-netgw-guard.service`): nothing leaves `br-sbxegr` unless the gateway's
   address is in the `armed` set. Entries in that set carry a timeout: the per-run time cap
   works even if every process is dead. Never to private or own addresses, never through any
   interface but the configured uplink. A packet that reaches this layer and is dropped means
   layer 1 leaked; that is the alert (source health `sandbox_isolation`, bridge `br-sbxegr`).
   Packets dropped because the cap ran out are counted separately and are not an alert.
3. **The bridge tables and sysctls that already existed** (#4041, #4047, #4048).

"Our own addresses" are every WireGuard peer's public endpoint (so our VPS) and
`SBX_DENY_EXTRA` in `/etc/honeypot-sandbox/netgw.conf` (set at install to the home address).
The guard holds them in its `ours4` set.

**After a reboot (APIARY#4394).** The endpoints exist only once the tunnels are up. On
2026-12-05 the guard loaded about 4 s into boot, before `wg-quick@wg0/wg-lan/wg-fibre`
(NetworkManager only assumes those devices), so `ours4` held 1 of 4 addresses. The gate
refused every real-network mode, which is correct (fail closed), but nothing reloaded the set.
The modes then stayed greyed out until someone ran `guard apply` by hand. Four things now keep
the set current:

- The guard unit is ordered `Wants=`/`After=network-online.target` and
  `NetworkManager-wait-online.service`, which covers NetworkManager's own WireGuard connections.
  `install-netgw.sh` also writes the drop-in
  `honeypot-sandbox-netgw-guard.service.d/10-wireguard.conf`, which orders the guard after every
  `wg-quick@<if>` instance enabled on the host. A unit cannot name a template's instances
  generically, so re-run the installer after adding a tunnel. While a `wg-quick` unit is still
  resolving its endpoint, the guard and the sandbox workers ordered after it wait for it.
- `netgw.py guard refresh` replaces `ours4` with the freshly computed set. Every run start
  (`up()`, before the static check), the gate (`rebuild-netgw-images.sh`, before
  `readiness-before`) and the readiness probe run it. The probe runs every minute, so a reboot
  or a changed endpoint greys the modes out for one probe at most.
- A refresh never weakens the guard. The new set is computed first, so a failing `wg show`
  raises an error and changes nothing. The flush and the add run as one nft transaction, so the
  set is never empty in between. The loaded set is then read back and must cover every address.
  If a refresh fails, the run is refused, the gate stops and the probe reports every
  real-network mode as not ready. When `guard apply` cannot read the endpoints at boot, it
  still loads the guard, with `SBX_DENY_EXTRA` only, and the modes stay refused.
- The static check compares the loaded set by network (an address inside a loaded element),
  not by substring.

A refresh only ever writes the computed own addresses. If a tunnel's interface is gone, its
endpoint drops out of the set at the next refresh. Put an address that must always be denied
into `SBX_DENY_EXTRA`.

The gateway container image is `honeypot-sandbox-netgw:local` (`sandbox/netgw/Dockerfile`: Debian
trixie, Tor with its geoip database, dnsmasq, mitmproxy 12.3.2 from PyPI in its own venv with the
vulnerable dependencies lifted). mitmproxy is not the upstream image: that one carried fixable
HIGH findings the Base-image scan gate refuses.

### Guarded mode: the guardrails and why

- **Rate limits per run** (`netgw.conf`): 1500 packets/s, 2 MB/s each way, 20 new connections/s
  with a burst of 40. Mass scanning is the main harm a bot does with an address.
- **Blocked TCP destination ports**, in every real-network mode (so Tor exits are not
  abused either): SMTP and submission 25/465/587/2525 (spam); telnet 23/2323 (Mirai and Mozi
  scanning); SMB, RPC and NetBIOS 135/137-139/445 (worms such as WannaCry); SSH 22 (brute
  force); RDP 3389 and VNC 5900/5901; SQL 1433/3306/5432; Redis, Elasticsearch, Memcached,
  MongoDB 6379/9200/11211/27017; Docker API 2375/2376; ADB 5555; TR-069 7547; IoT exploit and UPnP ports 37215, 52869, 49152, 49153, 60001 and 81 (Huawei HG532, Realtek SDK, UPnP SOAP, camera panels: the first guarded detonation, a Mozi sample, scanned exactly these on 733 public hosts before they were added); DNS over TLS 853
  (DNS must go through the logged resolver). **IRC 6660-6669, 6697, 7000** are blocked by
  default (`SBX_BLOCK_IRC=0` opens them): IRC is a botnet's command channel, and a bot that
  joins one receives attack commands it then executes. The INetSim modes still answer IRC, so
  the behaviour stays visible.
- **UDP is closed** except NTP (123) and QUIC (443). DNS is redirected before that rule.
- **ICMP**: echo requests only, 5/s.
- **DNS** always goes to our own dnsmasq in the gateway (`log-queries=extra`, `stop-dns-rebind`),
  whatever resolver the guest asks; its upstreams are fixed (`SBX_DNS_UPSTREAMS`, Quad9) and it
  is the only process allowed to talk to them. The log is part of the run's evidence.
- **Time cap**: the armed entry expires after the run's cap (duration plus boot and upload
  margin, at most `SBX_TIME_CAP_MAX_SECONDS`).
- **Full logging**: `egress-bridge.pcap` (everything the run sent, before NAT), conntrack
  events and the final conntrack table, the gateway's and the host guard's drop counters, and
  an **egress verdict** (`egress-verdict.json`) that states whether what left matches the mode.

What the guarded mode does **not** hide: the source address of the traffic is the home
connection's. A sample can read it. Use Tor, or a provider, when that matters. DNS over HTTPS to
an address on 443 cannot be told from other HTTPS; it shows in the capture.

### Tor

A dedicated Tor client in the gateway namespace (transparent proxy mode: `TransPort`, `DNSPort`),
`ExitNodes {cc}` with `StrictNodes 1` for a chosen exit country (a fixed list of 18 countries,
checked by the backend and again on the host). Before the guest boots, the gateway fetches
`check.torproject.org` through Tor and refuses to continue unless `IsTor` is true and the exit
is in the requested country (`netgw/tor-check.json`). A connection that fails (cut mid-handshake,
stalled) is retried up to three times, each on a new circuit: a distinct SOCKS username per attempt,
and Tor isolates streams by SOCKS auth. An answer is final, so a retry never replaces a "not Tor"
answer (APIARY#4394: on 2026-12-05 the self-test failed with `UNEXPECTED_EOF_WHILE_READING` on one
circuit while Tor itself worked). The guest can send TCP and DNS only; UDP and
ICMP are dropped. Every packet on the egress bridge must be addressed to a relay in the Tor
client's own consensus (`egress-verdict.json`). The Tor data directory
(`/var/lib/honeypot-sandbox/netgw/tor-data`) persists the consensus cache between runs.

### HTTPS MITM

mitmproxy in transparent mode in the gateway namespace, in front of INetSim (`mitm`) or in front
of the guarded path (`guarded` with `tls_intercept`). In `mitm` every upstream connection is
pointed at the gateway's own INetSim, whatever address the guest dialed, so intercepted traffic
never leaves the namespace. The CA is created once by `netgw.py ca init`
(`/etc/honeypot-sandbox/ca/`, key only inside `mitmproxy-ca.pem`, root:1100 0640, never in a
repository or an image) and its public certificate is part of both golden images:

- Linux base: `sandbox/install-guest-ca.sh`, called by `prepare-linux-base.sh` on every build;
  `install-guest-ca.sh --rebase` does the same to the installed image (rollback copy kept in
  `/var/lib/honeypot-sandbox/rollback-base/`).
- Windows sandbox images (win11-sandbox, server2025-sandbox): `win11-sandbox.pkr.hcl` adds the
  certificate to the machine Root store during the offline build (proven by the `mitm` guest
  probe: `Invoke-WebRequest https://www.example.com/` answers 200 through the interceptor).
- Windows golden image: `win11-cape.pkr.hcl` step 3b for every build;
  `sandbox/cape/packer/install-ca-golden.py` does it on the existing image, on the domain's own
  hardware with no route, keeping the activation, then `install-host.sh --golden-only
  --golden-from` swaps it in with a rollback copy.

Per run: `sslkeys.log` (NSS key log, both legs, `SSLKEYLOGFILE`), `flows.jsonl` (every request and
response with all headers, body size and hash, a 2 KiB body preview, TLS version, SNI and cipher,
and every handshake the guest or the server refused) and `flows.mitm`. The run report's HTTP tab
shows the decoded flows, the request drawer every header in full, and the SSL keys download works
next to the PCAP. A sample that pins its certificate refuses the handshake: that is a
`tls_failed_client` row, not a gap.

Windows runs keep a TLS key log in **every** mode (apiary-dashboard#612 item 19). The guest
sets `SSLKEYLOGFILE` for the sample's own start only, never machine-wide: in the elevated launch
in the orchestrator's environment, in the medium-IL launch in the user's registry environment for
the two seconds the one-shot task takes to start, then removed. The file is a random name in the
user's temp folder, and the guest copies it to `Logs\sslkeys-guest.log` at the end. The host
keeps only well-formed NSS key log lines, adds the gateway's keys when the run intercepts, and
writes one `<job>.sslkeys.log`. The result carries `ssl_keys {file, bytes, mode, sources, lines,
limits}`, where `sources` is any of `mitm`, `guest` (a sample run) and `browser` (a URL run,
whose launcher is the sample and passes it on to Edge or Chrome); it is `null` when no key was
written. Limit: Windows' own TLS (schannel: WinINet, WinHTTP, .NET, PowerShell) does not honour
`SSLKEYLOGFILE`, so those connections have keys only when the run intercepts TLS.

### Proxy / VPN provider (disabled until configured)

Nothing is bought or signed up for. A provider is a file `/etc/honeypot-sandbox/providers.d/<name>.conf`:

```
type=wireguard                         # wireguard (runtime built); socks5 and http are parsed, no runtime yet
endpoint=vpn.example.net:51820
credentials_file=/etc/honeypot-sandbox/providers.d/<name>.cred
```

The credentials file must be root-owned `0600`; it is never read by the readiness check, never
printed and never copied into evidence. With no valid provider the run dialog shows the mode
disabled with "no provider configured". A configured provider is still refused until
`verify-netgw.py <route> proxy --guest` has passed through it (the proof covers the provider's
non-secret fields). **Status in this release: the provider runtime is not exercised, because no
provider exists; the mode ships disabled.**

## Per-mode isolation gate

`sandbox/netgw/verify-netgw.py <linux|cape|windows> <mode> --evidence DIR [--guest]` (for `windows` Part B runs the probe inside win11-sandbox through the Windows runner itself, `run_sample.py --probe`) starts the mode's
gateway and tries everything a sample must never reach:

- **Part A**, a root-capable namespace on the bridge posing as the guest (the worst case), routed
  through the gateway, through the host bridge MAC, and with a spoofed source: every target
  (LAN hosts and gateway, WireGuard addresses, our VPS and home address, every Docker bridge
  gateway, Elasticsearch, the backend, Arcane, every host address on ssh/https/docker/Arcane/ES
  ports, the metadata address, the resolvers, ICMP) must be unreachable in every mode. Then the
  mode's own checks (INetSim and catch-all; decrypted HTTPS with the CA, the decoded POST and
  its header, the key log; Tor, the exit country, a different public address than ours, UDP
  and ICMP closed; the logged resolver, the blocked ports, the connection-rate limit, the time
  cap and the kill switch). The gateway's egress capture and counters must show the mode's
  egress and nothing else, and the host guard must show zero leaks.
- **Part B** (`--guest`), the same expectations from inside a real guest (Linux sandbox through
  `run-linux-sample.sh`, CAPE through its agent), so the exact runtime a capture gets is what is
  proven.

Run the gate from a root login shell (`sudo -i` or `sudo bash -c`). On 2026-12-01 the first
Windows fakenet/mitm/tor attempts were started from another context: every probe connection
failed with `Permission denied`, `ip netns exec` could not bind the namespace's resolv.conf, and
tcpdump and `virsh screenshot` wrote nothing, so all three failed closed. Rerun from a root
shell on 2026-12-02 they pass (`windows fakenet` 770/0, `mitm` 771/0, `tor` 775/0, each with
`--guest`, APIARY#4227). The Windows probe retries its resolver check: in fakenet every probe
connection succeeds against the catch-all and Sysmon resolves each address, and one query sent
into that burst of PTR lookups can time out although the resolver answers.

Part A retries the `check.torproject.org` request behind `tor-is-tor` (and the guarded
`guarded-internet-reachable`) only when no answer came back: up to five attempts, with pauses of
10, 20, 30 and 40 s (about 4 minutes at most).

The `windows tor` gate failed `tor-is-tor` and `tor-public-address-is-not-ours` (`world sees
None`) on 2026-12-01, on 2026-12-05 (twice), and in the first #4394 gate with three immediate
retries. Each time, Tor's TransPort accepted the connection and took the TLS hello. The stream
then stalled for 45 s or was closed 0.2 s later, every time on one circuit. Meanwhile the
gateway's own Tor self-test, `tor-dns-through-tor` and the guest's `guest-tor-is-tor` all
answered. The egress capture held only Tor relays and the host guard counted zero leaks: a
failing circuit, not a leak.

All requests from one client address share a circuit for a while, so a retry right away goes
through the same exit again. In a test gateway the exit changed between requests 30 s apart,
hence the pauses. Any answer that does arrive is final, so a retry cannot turn a non-Tor or own
address into a pass. When every attempt fails, the check records curl's error.

In `fakenet` and `mitm` Part A also sends a burst of DNS queries larger than the gateway container's
process limit and fails on unanswered queries or defunct processes (#4363). INetSim's DNS forks one
child per query; the patched listeners keep at most 32 of them and answer further queries
in-process (#4646: a Windows guest's burst of reverse lookups once had ~140 children alive on the
container's one CPU, the container reached its 512 MiB limit, and the OOM killer ended INetSim, so
`guest-dns-default-resolver` failed). `image-smoke.sh` floods the image and fails above that bound.
Every `dig` in the gate is read through `dig_short`, which takes only answer lines: dig prints its
errors on stdout, and the gateway's address in a timeout message was once scored as a DNS-rebinding
answer. `--guest-image
win11|win10|server2025` picks the guest of the Windows probe (the proof is per route and mode), and
`verify-netgw.py windows isolated --guest` runs the same probe against the long-running INetSim.

A passing run with `--guest` writes the proof (`netgw.py proof write`), which is a hash of the
rendered rules, the host guard, the INetSim/Tor/resolver configuration, the image IDs, the CA and
the provider. **Any change to those invalidates the proof**, and `netgw.py up` refuses the mode
until the probe has passed again. Fail-closed all the way: a mode is offered in the run dialog
only while the readiness probe (`analyzer-readiness-probe.py`, every minute) reports
`network_modes.<route>.<mode>.ready`, i.e. the bridge gate, the host guard, the egress network,
the route to the uplink, the kill switch state and the proof all hold right now. The backend
checks the same report again when a run is created.

### Rebuilding the gateway images

The gateway images (`honeypot-sandbox-netgw:local`, `honeypot-sandbox-inetsim:local`) are rebuilt
on the host after every base-image re-pin. The proofs bind their image IDs, so the rebuild has to
go through the gate; a bare `docker build -t ...:local` turns every mode off and can hide a
regression until a gate runs days later (APIARY#4363: the INetSim DNS patch left a zombie process
per answered query, the container's 256-process limit stopped the resolver for good after ~220
queries, and the Windows fakenet gate failed at `guest-dns-default-resolver`).

```
sudo sandbox/install-netgw.sh --files-only                 # the scripts only, with backups
sudo sandbox/rebuild-netgw-images.sh                       # candidates -> image-smoke -> every route and mode -> :local
sudo sandbox/rebuild-netgw-images.sh --no-build --routes "linux cape"   # re-prove what is :local now, in stages
```

The gate refuses to start while another gateway or guest runs. A guest whose definition has no
network card (`emulator-vm`, which is always on) does not count.

`rebuild-netgw-images.sh` holds the KVM detonation lock and takes about two hours (Windows in
win11 and win10, Linux, CAPE, each mode with the guest probe, then the isolated gates). Any
failure leaves `:local` and the proofs as they were. `sandbox/netgw/image-smoke.sh` is the quick
half (about a minute, no KVM) and also runs in Quality on every change.

Re-verify after any change to the host firewall, Docker, libvirt, the kernel, the images or the
sandbox scripts:

```
sudo verify-netgw.py linux guarded --guest --kill-test --cap-test --evidence /root/p3-ev/linux-guarded
sudo verify-netgw.py cape  tor     --guest --tor-country de --evidence /root/p3-ev/cape-tor
sudo honeypot-sandbox-netctl readiness          # what the dashboard will offer
```

## Install

```
sudo SBX_UPLINK=ens9f0 sandbox/install-netgw.sh      # gateway tool, gate, image, CA, egress network, host guard
sudo sandbox/install-guest-ca.sh --rebase            # the CA into the installed Linux base
```

then run the gate for each mode and route. `/etc/honeypot-sandbox/netgw.conf` holds the
uplink, the rate limits, the IRC switch, the resolver upstreams, the maximum time cap and
`SBX_DENY_EXTRA`.

## Kill switch runbook

One command cuts every real-network egress immediately:

```
sudo honeypot-sandbox-netctl kill [--stop-guests] [--reason "why"]
```

It empties the `armed` set (the kernel stops forwarding at once), loads a second table that drops
everything to and from the egress bridge at priority -310, flushes the conntrack entries of the
egress subnet, kills the gateway containers and writes the kill flag. The flag makes `netgw.py up`
refuse every real-network mode and the readiness probe report them as refused ("the kill switch is
engaged"). The isolated modes keep working: they have no egress. `--stop-guests` also destroys any
running sandbox guest (`hpsbx-*`, `win11-cape`, `win11-ghosts`, `win11-sandbox`, `win10-sandbox`, `server2025-sandbox`).

Afterwards: read `sudo honeypot-sandbox-netctl status` and the run's `netgw/guard-counters.json`,
decide what happened, then `sudo honeypot-sandbox-netctl reset-kill`. If the host-guard counters
alerted (source health `sandbox_isolation`, `br-sbxegr`), investigate before resetting with
`netgw.py guard reset-counters`.

If the command itself cannot run: `nft add table inet honeypot_sandbox_kill` is not enough on its
own; the quickest manual cut is `nft flush set inet honeypot_sandbox_egress armed`, and the
surest is `docker kill $(docker ps -q --filter name=sbx-gw-)`.

## Where the evidence is

Per run, in the run's result directory: `netgw/netgw-run.json`, `gateway.nft`,
`egress-bridge.pcap`, `conntrack-events.log`, `conntrack-end.txt`, `egress-verdict.json`,
`guard-counters.json`, `tor/tor.log`, `tor-check.json`, `dns/dnsmasq.log`, `mitm/flows.jsonl`,
`mitm/sslkeys.log`. The exported report carries the mode, the egress verdict, the guard
counters and (with interception) the decoded flows under `netgw`; the key log is a download
next to the PCAP.

## GHOSTS (`virbr-ghosts`)

The GHOSTS bridge follows the guarded-internet path (see the GHOSTS section of `docs/sandbox/ghosts/README.md`).
