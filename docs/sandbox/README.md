# Hard-isolated malware sandbox plan

The homeserver supports this design: Intel VT-x is enabled, `/dev/kvm` is
available, KVM is loaded, and IOMMU is on with **94 groups** (re-measured
2026-09-27). This was not free on Rocky: #1609 recorded 87 groups on the old
Ubuntu host, and the 2026-09-03 Rocky 10 rebuild came up with **zero**, so
`install-homeserver.sh`'s `step_vfio_gpu_passthrough` adds `intel_iommu=on`
to the kernel command line. The foundation
installer provisions system libvirt and the dedicated isolated network.

## Route selection and evidence return across four dynamic-detonation routes

The workbench's registry (`backend-service/src/workbench_domain.rs`) offers four
routes to dynamic detonation, not one sandbox with options. Each is its own
guest, network, spool, and result format — this section is the canonical
side-by-side comparison; each route's own internal detail lives in its own
section below (Linux) or its own directory (`sandbox/windows/`,
`sandbox/ghosts/`, `sandbox/cape/`).

```mermaid
flowchart TB
  workbench["Payload workbench —<br/>analyst selects a route<br/>(backend-service/src/workbench_domain.rs)"]

  subgraph linuxRoute["linux-sandbox"]
    direction TB
    linuxNet["virbr-hpsbx — layer-2 only,<br/>isolated by default, no WAN"]
    linuxGuest["disposable Linux guest,<br/>own lock: honeypot-sandbox-<br/>worker.lock"]
  end

  subgraph winRoute["windows-sandbox — isolated"]
    direction TB
    winNet["sandbox-network.xml —<br/>10.10.10.0/24, INetSim +<br/>optional mitmproxy, no WAN"]
    winGuest["Windows 11 guest,<br/>docker-compose.sandbox.yml<br/>gateway (Zeek/Suricata/tcpdump),<br/>started/stopped per detonation"]
  end

  subgraph ghostsRoute["windows-ghosts — ⚠ WAN-permitted"]
    direction TB
    ghostsNet["virbr-ghosts — only<br/>LAN/RFC1918 firewalled,<br/>real internet reachable"]
    ghostsGuest["Windows 11 guest,<br/>GHOSTS NPC persona,<br/>own ghosts-api + ghosts-postgres,<br/>own lock only"]
  end

  subgraph capeRoute["cape"]
    direction TB
    capeNet["cape's own network<br/>(10.91.0.x), own golden image"]
    capeGuest["Windows guest under CAPE's<br/>own cuckoo.py orchestration<br/>(runs on the host directly,<br/>not in Docker) + cape-mongo"]
  end

  sharedLock{{"honeypot-kvm-detonation.lock —<br/>shared ONLY between windows-sandbox<br/>and cape (#320): 48 logical CPUs total,<br/>win11-sandbox alone already 8 vCPU.<br/>Held only around the actual detonation<br/>call, not the whole drain loop.<br/>linux-sandbox and windows-ghosts are<br/>NOT part of this lock — independent,<br/>can run concurrently with anything."}}

  workbench -->|"hash-only request,<br/>SANDBOX_REQUEST_DIR"| linuxRoute
  workbench -->|"hash-only request,<br/>WINDOWS_SANDBOX_REQUEST_DIR"| winRoute
  workbench -->|"hash-only request,<br/>GHOSTS_SANDBOX_REQUEST_DIR"| ghostsRoute
  workbench -->|"hash-only request,<br/>CAPE_REQUEST_DIR"| capeRoute

  winRoute -.-> sharedLock
  capeRoute -.-> sharedLock

  linuxRoute -->|"read-only result,<br/>/sandbox/{job}"| workbench
  winRoute -->|"read-only result,<br/>/sandbox/{job}"| workbench
  ghostsRoute -->|"read-only result,<br/>/sandbox/{job}"| workbench
  capeRoute -->|"read-only result,<br/>/cape/{sha256}"| workbench
```

**The dashboard never calls libvirt, Docker, CAPE, or systemd directly for
any of the four routes.** Every route follows the same shared trust
boundary the workbench's own trust-boundary section describes: the browser
supplies a captured SHA-256 and an analyzer ID, the server writes an empty
`{sha256}.request` marker into that route's own spool directory, and a
separate host-owned worker (a systemd path-unit-triggered script for
Linux/Windows-isolated/GHOSTS, CAPE's own host-resident `cuckoo.py` process
for CAPE) claims the marker, drives the actual hypervisor, and writes a
read-only result back. No sample bytes, path, command, VM definition, or
credential ever crosses the dashboard/host boundary for any of the four.

**Only `windows-sandbox` and `cape` ever wait on each other; the other two
never wait on anything.** `sandbox/windows/run_pending.sh` and
`sandbox/cape/worker/cape-worker.py` share one host-wide
`honeypot-kvm-detonation.lock` (#320) — a real capacity constraint, not a
correctness one: both are KVM/QEMU domains on the same 48-logical-CPU host,
and `windows-sandbox`'s own guest is already configured for 8 vCPU. The
lock is held only around the actual detonation call, never the whole drain
loop, so an idle worker on either side never blocks the other. `linux-sandbox`
and `windows-ghosts` each hold only their own independent per-worker lock
(collapsing overlapping systemd path-unit triggers into one drain) and are
not part of the shared lock at all — either can run fully concurrently with
any of the other three.

**`windows-ghosts` is the one route that deliberately does not air-gap the
guest.** Every other route's guest reaches only a fake internet (INetSim
on the Linux and Windows bridges, FakeNet-NG inside the Windows guest) — a sample's
C2 checkins and second-stage downloads go nowhere real. `windows-ghosts`'s
`virbr-ghosts` network firewalls off only LAN/RFC1918 ranges and leaves the
real internet reachable, specifically so a GHOSTS-driven persona's
real-infrastructure interactions are observable. This is a deliberate,
loud exception — see `docs/payload-analysis-workbench.md`'s own registry
table entry for the analyst-facing ⚠ warning this route carries — not an
isolation gap in the other three routes.

## Isolation boundary

Use KVM/QEMU virtual machines, never Docker containers, for dynamic execution.
Every analysis uses a fresh QCOW2 overlay backed by a read-only golden image.
The guest has no shared folders, clipboard, USB passthrough, host filesystem,
Docker socket, guest agent, or physical NIC. Secure Boot/TPM may be enabled for
Windows realism, but host secrets must never be enrolled into the guest.

`network.xml` defines a layer-2-only libvirt bridge with no `<forward>`, DHCP,
NAT, or physical uplink. The default `SANDBOX_NETWORK_MODE=isolated` therefore
cannot reach the host, LAN, WireGuard, Docker bridges, or Internet. The host
enforces that on its own as well (`linux-isolation.nft`, #4041), and INetSim
answers the guest's DNS and HTTP/S at `198.18.0.1`; see
[Linux sandbox: install, isolation, re-verification](#linux-sandbox-install-isolation-re-verification-4041). Optional
controlled forensic egress adds only a DNS endpoint and an allowlisted
HTTP/HTTPS proxy at `198.18.0.1`; an early nftables chain rejects every other
host or forwarded packet. It never enables IP forwarding or libvirt NAT.

Samples are injected only while the analysis VM is powered off using
`virt-copy-in`/libguestfs. Results and PCAP are extracted only after forced
shutdown using `virt-copy-out`. The overlay is then destroyed. This avoids a
host-to-guest management service and prevents a compromised guest from pushing
data back to the host.

```mermaid
flowchart TB
  subgraph host["host (root-owned)"]
    golden[("golden image<br/>read-only qcow2")]
    overlay[("per-job overlay<br/>fresh qcow2, writable")]
    inbox[("inbox / results<br/>hypervisor account: no access")]
    golden -.->|"backing file, never written"| overlay
  end

  subgraph bridge["virbr-hpsbx (layer-2 only, no &lt;forward&gt;)"]
    direction TB
    note["no DHCP, no NAT,<br/>no physical uplink"]
  end

  subgraph vm["transient sandbox VM"]
    direction TB
    sample["sample<br/>fixed per-job MAC,<br/>honeypot-sandbox-strict filter"]
  end

  subgraph egress["optional controlled forensic egress<br/>(SANDBOX_NETWORK_MODE=controlled only)"]
    direction TB
    nft["early nftables chain<br/>rejects everything else"]
    dns["logged DNS resolver"]
    proxy["Squid @ 198.18.0.1<br/>allowlisted domains only"]
    nft --> dns
    nft --> proxy
  end

  overlay -->|"virt-copy-in while powered off"| vm
  vm -->|"forced shutdown, then<br/>virt-copy-out"| overlay
  overlay -->|"exported once, then destroyed"| inbox

  vm <--> bridge
  bridge -.->|"isolated: dead end<br/>controlled: routed through"| egress
  egress -.->|"never: LAN, WireGuard,<br/>Docker bridges, direct Internet"| blocked["blocked"]

  style blocked fill:#000,color:#fff
```

Isolated mode (the default) never routes past the bridge at all — the egress
subgraph above doesn't exist on the wire until an operator explicitly runs
`install-forensic-egress.sh` and switches to controlled mode, and even then
the nftables chain accepts only DNS and the allowlisted proxy, nothing else.

## Provisioning sequence

1. Run `sudo ./install-host.sh` interactively. This installs KVM, libvirt,
   virt-install, OVMF, swtpm, libguestfs, qemu-img, and nftables; creates
   `/var/lib/honeypot-sandbox`; defines the isolated network; and disables the
   default libvirt NAT network.
   On an existing installation, `sudo bash ./repair-permissions.sh` applies the
   narrow QEMU ACLs: golden images are read-only, disposable overlays are
   writable, and inbox/results remain inaccessible to the hypervisor account.
2. Build the Linux desktop guest (Ubuntu 26.04 LTS, XFCE; the image every Linux
   run uses since #4182) with `sudo bash ./linux-desktop/build-desktop-image.sh`,
   see [linux-desktop.md](linux-desktop.md). The older console-only image below
   stays as the fallback (`SANDBOX_LINUX_GUEST=headless`).
   Prepare the signed Ubuntu 24.04 LTS console base with
   `sudo bash ./prepare-linux-base.sh`. The script verifies Canonical's signed
   checksum with Ubuntu's packaged cloud-image keyring, creates a 20 GiB qcow2
   target, expands the actual guest root filesystem with `virt-resize`,
   customizes the image offline, disables SSH, and installs the observation
   tools. Merely enlarging the qcow2 container does not enlarge the filesystem
   and causes guest APT to report that `/var/cache/apt/archives` is full.
3. Validate that a test guest cannot reach the host's LAN, WireGuard addresses,
   Docker bridges, DNS resolvers, or Internet. Capture these tests as release
   gates before permitting malware execution:
   `sudo bash ./verify-linux-isolation.sh --guest --evidence <dir>` (#4041,
   described in the next section).
4. Start a job with `sudo bash ./run-linux-sample.sh
   --i-understand-this-executes-untrusted-code /absolute/path/to/sample`. The
   runner injects one sample offline, boots with fixed CPU/RAM/time limits, and
   destroys the VM and overlay after offline result extraction.
5. The installed queue worker consumes only hashes and copies bounded JSON
   results to the dashboard. It never accepts arbitrary paths, libvirt XML, or
   shell arguments.
6. Optional: run `sudo bash ./install-forensic-egress.sh`. This installs
   host-side logged DNS and a Squid retrieval proxy outside Docker, switches
   `SANDBOX_NETWORK_MODE` to `controlled`, and permits only the domains in
   `forensic-egress-allowed-domains-read.txt` and
   `forensic-egress-allowed-domains-write.txt`. DNS answers are real; both
   queries and responses are retained in the per-job capture. Direct guest
   connections, private destinations, arbitrary domains, and non-HTTP
   protocols stay blocked. The allowlist bounds *where* a sample may connect,
   not what it may do there (#3072): squid cannot see inside an established
   CONNECT tunnel, so every allowlisted domain is reachable for upload as
   much as for download, and tunneled volume shows up in the access log
   without being capped by it.

   **Decision recorded (#3072):** the two files split destinations into a
   read-class set (no write/mutate API reachable there without credentials
   the sandbox doesn't hold -- `raw.githubusercontent.com`, GitHub Pages,
   static asset/status CDNs) and a write-class set (`github.com` itself,
   whose smart-HTTP protocol POSTs even for clone/fetch so it can't be
   pinned to a read-only subset -- this also covers `codeload.github.com`,
   a `github.com` subdomain, so it is not separately listed; `pastebin.com`,
   which has its own anonymous paste-creation API). Squid logs each class to its own file
   (`access-read.log`/`access-write.log`) alongside the combined log, so "what
   did a write-capable destination see" is a grep away instead of a
   post-hoc cross-reference.

   This buys operators a config-legible risk boundary and a narrower, faster
   thing to review after a run: the write-class file is short and is exactly
   the set an operator would cut first if a future sample's job doesn't need
   bidirectional GitHub/Pastebin access at all. It does **not** enforce
   anything squid didn't already enforce -- both classes remain fully
   bidirectional CONNECT tunnels, and a read-class domain still permits
   exfiltration via URL-encoded GET requests (a request that is structurally
   a "read" can still carry an attacker-chosen payload in the path or query
   string; the domain doesn't need a write API for that). Full TLS
   interception (MITM) at the proxy, which would let squid actually see
   method and path inside the tunnel and close that gap, is **deliberately
   deferred**: real engineering lift, breaks certificate pinning some
   retrieval targets may use, and `SANDBOX_NETWORK_MODE=controlled` doesn't
   yet see enough use to justify it. Revisit if that changes.

For a new or existing foundation, the complete Wine-enabled installation can
instead be run in the safe order with one command. It pauses an idle worker,
rebuilds the signed golden image, repairs permissions, installs controlled
egress, runs both smoke tests, and re-enables the queue only after success:

```bash
sudo bash /opt/stacks/apiary/sandbox/install-windows-forensics.sh
```

## Linux sandbox: install, isolation, re-verification (#4041)

This is the current, measured state of the `linux-sandbox` route on the
homeserver. Everything here runs as root on the host from a checkout of this
repository.

### How one detonation runs

| Aspect | What the runner does |
|---|---|
| Boundary | A transient KVM domain (`virt-install --transient`), never a container. Fresh qcow2 overlay on the read-only Ubuntu 24.04 base, destroyed with the domain after extraction. |
| Base image | Root-owned `0444`, labelled `virt_content_t`, on a read-only bind mount of `base/` (`seal-linux-base.sh`, `honeypot-sandbox-base.mount`, #4047). The runner refuses an unsealed base. `chattr +i` is not used: libvirt relabels and locks every image in the backing chain by opening it read-write, which fails with `EPERM` on an immutable file (the guest never starts); on a read-only mount the same calls fail with `EROFS`, which libvirt accepts. `prepare-linux-base.sh` and `extract-linux-boot.sh` unseal and reseal around their writes. |
| Sample delivery | `virt-customize` copies the sample into the powered-off overlay. Results come back with `virt-copy-out` after power-off. No guest agent, no shared folder, no SSH. |
| Guest hardware | 2 vCPU (`host-model`, VMX removed), 3 GiB (`SANDBOX_VM_MEMORY_MB`), one SATA disk, one virtio NIC with a fixed per-job MAC and the `honeypot-sandbox-strict` nwfilter (no MAC spoofing, no non-IP L2). No graphics, video, sound or host devices. Since #4047 also no `org.qemu.guest_agent.0` virtio-serial channel (virt-install adds one by default), no USB controller, no balloon, no vmport and no virtio-rng: the 6.8 guest kernel seeds its CRNG from RDRAND/RDSEED (`crng init done` at 0.02 s). The q35 chipset's iTCO watchdog and PS/2 controller cannot be removed; the watchdog powers the guest off instead of resetting it, and `on_reboot`/`on_crash` destroy the guest, so it cannot re-run itself. |
| Sample process | uid 1500, `setpriv --no-new-privs`, under `strace -ff`, `timeout 120s` (TERM, then KILL 10 s later). The guest kernel is the only one the sample can attack. |
| Host confinement | QEMU runs as `qemu` under SELinux sVirt (host is `Enforcing`); the libguestfs appliance that injects and extracts also uses the libvirt backend, so it is confined the same way. |
| Time limit | 240 s host deadline, then `virsh destroy`. The worker unit has `TimeoutStartSec=20min`. |
| Evidence | Host-side `tcpdump` on `virbr-hpsbx` filtered to the job's MAC (`network.pcap`, full frames, bounded to 2,000,000 packets (`SANDBOX_PCAP_MAX_PACKETS`, #3985) and 8 GiB (`SANDBOX_PCAP_MAX_BYTES`, also the Windows guest capture) per run; Zeek logs and Suricata output stop at 2 GiB per file (`SANDBOX_ZEEK_MAX_BYTES`, `SANDBOX_IDS_MAX_OUTPUT_BYTES`); `report.json` and the export list what was cut in `evidence_cut`, the screen recording is not limited by these (#5273)), guest-side capture, strace per process, process/socket/file snapshots, INetSim's `service.log`. Since #4047 also `egress-any.pcap`: `tcpdump -i any` of the sandbox subnet on every host interface (256-byte snaplen, 200,000 packets), summarised per interface in `egress-summary.json` and `report.json` `egress` by `egress-summary.py`, which reads the interface index from each packet (the guest's tap is gone by the time `tcpdump -r` would name it). `off_bridge_packets` is the egress figure: packets on anything but the bridge and the guest's tap; an interface no snapshot names counts as egress. Raw results stay root-only in `results/` (30-day retention); a bounded JSON report goes to `export/`. |

### Network

```
guest 198.18.0.2/24, default via 198.18.0.1, resolver 198.18.0.1
   |  virbr-hpsbx (libvirt "honeypot-sandbox": no <forward>, no <ip>, no DHCP)
   +-- sbx-linux-inetsim 198.18.0.1  (macvlan, internal: true, per job)
   x   host: no address on the bridge, and linux-isolation.nft drops
       input, forward and ARP from virbr-hpsbx at priority -300
```

- **INetSim** (`linux-inetsim.compose.yml`, image `honeypot-sandbox-inetsim:local`
  from `sandbox/windows/gateway/inetsim`) is started by `run-linux-sample.sh`
  right before the guest boots and removed with its network right after. Its
  macvlan is `internal: true`, so it has no route anywhere, and a macvlan
  cannot talk to its parent's host stack. All capabilities are dropped except
  `NET_BIND_SERVICE`/`SETUID`/`SETGID`. Its logs land in the job's result
  directory; `service.log` is exported as `artifacts.inetsim_service_log`.
- **Host egress-deny** (`linux-isolation.nft`, loaded by
  `honeypot-sandbox-isolation.service` at boot and by `install-worker.sh`):
  `inet` input and forward, and `arp` input, drop everything on
  `virbr-hpsbx`. Without it the bridge sits in firewalld's `libvirt` zone,
  which accepts ssh/dns/dhcp/icmp to the host; what kept a rooted guest out
  until now was only strict `rp_filter` on the bridge. The two `return` rules
  for `198.18.0.1:53/3128` only matter in controlled forensic-egress mode.
- **Kernel settings** (`90-apiary-sandbox-bridges.conf` in `/etc/sysctl.d`,
  #4047): strict `rp_filter`, IPv4 `forwarding=0`, no redirects and IPv6 off
  on `virbr-hpsbx`, `virbr-cape` and `virbr-sandbox`. udev applies the file
  when libvirt creates each bridge. The runners re-apply it before every boot
  (`linux-isolation.sh pin-sysctl`), because the first
  `net.ipv4.ip_forward=1` after a bridge exists (Docker, or the NAT `ghosts`
  network starting) resets forwarding on every interface. `all.rp_filter`
  stays 0 on purpose: it would also apply to the asymmetric WireGuard paths.
- **firewalld:** the bridge is in the built-in `drop` zone (target DROP),
  named in `network.xml` (`zone="drop"`) so libvirt puts it back there at
  every net-start; intra-zone forwarding is off. No firewalld reload is ever
  done for this (the host's runtime and permanent configs differ).
- **Fail closed:** `run-linux-sample.sh` runs `linux-isolation.sh verify`
  before every isolated-mode job and refuses to boot the guest if the tables
  are missing, the network gained a `<forward>` or `<ip>`, the bridge has a
  host address, the bridge sysctls or the zone are wrong, or a NAT rule
  matches the subnet. Controlled mode has its own gate,
  `linux-isolation.sh verify-controlled` (#4047; before that it skipped the
  gate entirely): every isolated-mode layer, plus the egress table exactly
  as `forensic-egress-network.nft`, `198.18.0.1/24` as the bridge's only
  address, both egress units active, only DNS and the proxy listening on
  `198.18.0.1`, and no catch-all entry in the allowlists.
- **Alert:** the readiness probe (`docs/payload-analysis-workbench.md`) reads the table's drop counters
  every minute. With strict `rp_filter` nothing from the bridge should even
  reach the table, so any `inet` input or forward drop means a guest got past
  `rp_filter`: source health shows an error banner, the dashboard raises a
  danger toast, and the route stays not ready until someone has looked and
  run `linux-isolation.sh reset-counters`. ARP drops are normal (guest ARP
  probes) and do not alert. `verify-linux-isolation.sh` zeroes the counters
  after its own deliberate probes, but only when they were zero before it.
- `SANDBOX_FAKE_INTERNET=none` in `/etc/default/honeypot-sandbox` turns
  INetSim off (the resolver then answers nothing). Controlled mode always
  turns it off, because the host takes `198.18.0.1` there.

### Install

```bash
# once per host: KVM/libvirt, the network, the nwfilter, the directory tree
sudo bash sandbox/install-host.sh
# signed Ubuntu 24.04 base + direct-boot kernel (needs internet on the host)
sudo bash sandbox/prepare-linux-base.sh
# if archive.ubuntu.com / security.ubuntu.com are unreachable, use an official
# country mirror for the image's package fetches (signatures still checked):
#   sudo SANDBOX_UBUNTU_MIRROR=de.archive.ubuntu.com bash sandbox/prepare-linux-base.sh
# build INetSim (first install only; later rebuilds go through sandbox/rebuild-netgw-images.sh,
# which proves the new image first, #4363) and load the isolation table, then prove the isolation
sudo docker build -t honeypot-sandbox-inetsim:local sandbox/windows/gateway/inetsim
sudo bash sandbox/linux-isolation.sh apply
sudo bash sandbox/verify-linux-isolation.sh --guest --evidence /var/tmp/linux-isolation
# only after RESULT: PASS
sudo bash sandbox/install-worker.sh
sudo bash sandbox/verify-linux-sandbox.sh
```

`prepare-linux-base.sh` uses libguestfs' direct backend for its own build
(Canonical's verified image, root-only work directory); the per-job overlay
work in `run-linux-sample.sh` keeps the confined libvirt backend and grants
`qemu` read/write on the fresh overlay before customizing it.

`install-worker.sh` installs the scripts to `/usr/local/libexec/honeypot-sandbox`
(SELinux will not let systemd run them from `/home`), including the
`windows/setup/host-paths.sh` helper the runner sources, the isolation table,
and the INetSim compose file and config. It enables, in this order:

| Unit | Role |
|---|---|
| `honeypot-sandbox-isolation.service` | oneshot, `RemainAfterExit`, loads `linux-isolation.nft` and the CAPE and Windows bridge tables (`bridge-isolation.sh apply cape|windows`); ordered before libvirt, the workers and CAPE |
| `var-lib-honeypot\x2dsandbox-base.mount` | read-only bind mount of `base/` (`seal-linux-base.sh seal`) |
| `honeypot-sandbox-web-requests.path` → `.service` | validates `{hash}.request` markers the dashboard drops in `requests/pending/`, resolves the capture, queues it |
| `honeypot-sandbox-worker.path` → `.service` | drains `inbox/queued/`, one guest at a time, writes the export. The path unit uses `PathExistsGlob=…/inbox/queued/*.json`, so systemd starts the worker again whenever it ends with a job still queued. A worker that finds its lock held (netgw gate, `grow-desktop-disk.sh`, a maintenance `flock`) waits up to `WORKER_LOCK_WAIT_SECS` (60 s), then leaves the job queued for the next trigger (#4443). A job is `<sha256>.json` for a capture queued without options, or `<sha256>-<run id>.json` for one workbench run, so several runs of one sample queued together each execute; their shared sample stays in `inbox/samples/` until no queued or running job needs it. Each export names its run (`run_id`), and the backend completes a run only from a result that names it (#4582) |
| `honeypot-sandbox-cleanup.timer` | retention |

`linux-runner.service` is **not** a host unit. It is copied into each guest
overlay and runs the sample inside the VM. Never install or enable it on the
host.

The dashboard backend and the ES importer read `export/` as uid 65534.
The other spool workers follow the same rule (#4459). The CAPE and Ghidra path
units use `PathExistsGlob=…/requests/pending/*.request`, their workers wait up to
`CAPE_LOCK_WAIT_SECS` / `GHIDRA_LOCK_WAIT_SECS` (60 s) for a running drain, list the
spool again after each pass, and pause `*_RETRY_PAUSE_SECS` (60 s) when they could not
consume the queue (service not ready), so systemd retries about once a minute instead
of in a hot loop. The Windows and GHOSTS chains keep `PathChanged`: their request
stays in the spool by design while the worker runs, so a glob would restart the
hand-off service in a tight loop. `run_pending.sh` waits `*_SANDBOX_LOCK_WAIT_SECS`
(60 s) and lists the spool again after each pass; the web-requests handlers wait
`WEB_REQUESTS_LOCK_WAIT_SECS` (45 s) for the resolver lock.

`install-worker.sh`, `worker.sh` and `submit-capture.sh` grant that uid read
on the directory with a default ACL (the #4024 pattern); `process-web-requests.sh`
grants it write on `requests/pending/`.

### The Windows detonation bridges: CAPE and windows-sandbox (#4048)

CAPE's guest image (`win11-cape.qcow2`) runs a 90-day Windows evaluation and
is rebuilt with Packer before each expiry:
[cape/golden-image-rebuild.md](cape/golden-image-rebuild.md) (ISO source,
offline build, guest password file, expiry and renewal, rollback). Current
expiry: 2027-02-27 23:56 UTC (rebuild by 2027-02-13); the readiness probe
warns 14 days ahead.

The Windows sandbox's images (`win11-sandbox.qcow2`, `server2025-sandbox.qcow2`)
are built offline the same way and carry the decoy-realism layer:
[windows/golden-image-rebuild.md](windows/golden-image-rebuild.md) (media and
licences, build, activation, expiry and rebuild dates) and
[windows/decoy-realism.md](windows/decoy-realism.md) (what is faked, the
anti-VM test).

`virbr-cape` and `virbr-sandbox` get the same model as `virbr-hpsbx`, with
the few host exceptions their designs need. Both keep a host address: CAPE's
host talks to its agent; on `virbr-sandbox` the address is only for capture
(the Windows runner has no live channel to the guest, #490).

| | `virbr-cape` (10.40.50.0/24) | `virbr-sandbox` (10.10.10.0/24) |
|---|---|---|
| Host table | `cape/cape-isolation.nft` | `windows/setup/windows-isolation.nft` |
| Guest -> host accepted | tcp `10.40.50.50 -> 10.40.50.1:2042` (CAPE result server), nothing else | nothing |
| Host -> guest accepted | tcp `:8000` (CAPE agent) and replies | nothing (sample in and logs out offline with libguestfs) |
| Forward | dropped both ways | dropped both ways |
| Resolver and router | INetSim `10.40.50.2` (`cape-inetsim.compose.yml`, internal macvlan) | INetSim `10.10.10.1` (`windows/setup/windows-gateway.compose.yml`, internal macvlan) or the run's netgw gateway |
| DHCP | `sbx-cape-dhcp` `10.40.50.3` on the same macvlan (`cape-dhcp.pl`, one MAC-pinned reservation); no dnsmasq on the host | `sbx-windows-dhcp` `10.10.10.3` on the same macvlan (`cape-dhcp.pl`, reservation `00:1a:a0:3c:4d:5e` -> `10.10.10.2`); no dnsmasq on the host (#4051) |
| firewalld | `drop` zone, one rich rule for 2042 | `drop` zone, no rich rule (the gate fails if the old DHCP rules are still there) |
| Runner gate | `capekvm.py` before every boot (via a two-command sudoers rule for `cape`), and `cape-worker.py` before every submission | `orchestrate/run_sample.py` before every boot |
| Drop alert | forward drops (a guest tried to leave its segment through the host) | forward drops |

Host-side DHCP does not work through these bridges: Docker turns
`br_netfilter` on host-wide (`bridge-nf-call-iptables=1`, not switchable per
bridge), and a broadcast DHCP request that crosses the bridge to a host
socket reaches firewalld's input without a conntrack entry, which firewalld
drops as `ct state invalid` before any zone rule (seen 2026-11-29; `notrack`
does not help). CAPE therefore gets its DHCP from a container on its internal
macvlan (`cape-dhcp.pl`, run from the INetSim image, which already has Perl),
and the host offers that guest nothing but the result server. The Windows
sandbox does the same since #4051 (`honeypot-windows-gateway.service`), and
its host offers the guest nothing at all. Neither network has a NAT
`<forward>`, and the gate checks that no masquerade or SNAT rule anywhere
matches the bridge or its subnet. `bridge-isolation.sh verify <cape|windows>`
renders the repo table in a throwaway network namespace and compares it with
the live one rule by rule, so any drift fails the gate.

CAPE's INetSim (`sbx-cape-inetsim`) has a health check that asks its own
resolver a name over UDP and TCP; while it fails, or the container is not
running, the analyzer readiness report shows the CAPE route as not ready
(#4057). The CAPE worker restarts the container before every analysis (#4060),
and the container removes its own stale pidfile, so `docker restart` works too.
The cause of the old failure was unreaped DNS query children filling the
container's `pids_limit` (fixed in the image by #4363 and #4646).

`virbr-ghosts` is deliberately not on this list: it is a NAT network by
design (`sandbox/ghosts/network.xml`). See #4048 for the open decision.

### Per-run network modes (#4102 phase 3)

A run chooses its network mode: isolated (default), fake net, HTTPS MITM, Tor with an exit
country, guarded internet, or a provider you configure (shipped disabled). Each real-network
mode runs behind a per-run gateway and a host egress guard, has its own fail-closed isolation
gate that must pass before its first detonation, and is cut by one kill-switch command. The
per-mode guarantees, how to re-verify them and the runbook are in
[network-modes.md](network-modes.md).

Live view and screen recordings (APIARY#4220): [live-view.md](live-view.md).
URL targets, the Browser-only check, uploads, the tools collection, share links at queue time, auto-delete across analyzers, statictools alone and the image inventory (APIARY#4221 to #4226, #4228): [run-targets.md](run-targets.md).
The Linux sandbox guest is an Ubuntu desktop (XFCE, LibreOffice, Firefox, Chrome, Thunderbird; persona, hardware identity, anti-VM check, documents and URL runs, rebuild cadence; APIARY#4182): [linux-desktop.md](linux-desktop.md).

The Linux sandbox's other guests (APIARY#4182): a Debian 13 arm64 server under QEMU's aarch64 emulator, [linux-arm.md](linux-arm.md), and Android 14 from the AOSP emulator image, [android.md](android.md). Every guest image's media, licence, renewal cadence and anti-VM state (before/after, what cannot be fixed): [guest-images.md](guest-images.md).

### Re-verify the isolation

Run this after any change to the host firewall, firewalld, Docker, libvirt or
the kernel, and before re-enabling the queue after maintenance:

```bash
sudo bash /usr/local/libexec/honeypot-sandbox/linux-isolation.sh verify
sudo bash sandbox/verify-linux-isolation.sh --guest --evidence /var/tmp/linux-isolation-$(date -u +%Y%m%dT%H%M%SZ)
```

`verify-linux-isolation.sh` is benign: it executes nothing captured.

- **Part A** attaches a root-capable network namespace to `virbr-hpsbx`
  (the worst case: a guest whose kernel is compromised), gives it its own
  address and the host bridge MAC as default gateway, and tries TCP and ICMP
  to 1.1.1.1, 8.8.8.8, WireGuard `10.8.0.1`/`10.8.0.2`, every host address
  on the uplinks, WireGuard and the other sandbox bridges (ssh, https, 2375),
  the Elasticsearch and backend containers, the host resolvers, the metadata
  address and ARP for each host address. It also tries egress from inside
  the INetSim container. Every one must fail. INetSim DNS must answer
  `198.18.0.1` for a real domain, and INetSim HTTP must answer 200.
- **Part B** (`--guest`) submits `isolation-probe-guest.sh` through
  `run-linux-sample.sh`, so the same checks run as uid 1500 inside a real
  disposable guest.

It prints `PASS`/`FAIL` per check and the drop counters before and after,
and exits non-zero on any failure. Any `FAIL` means: do not detonate, stop
the queue (`systemctl stop honeypot-sandbox-worker.path
honeypot-sandbox-web-requests.path`), and find out why.

During a detonation, real egress shows up (if it ever did) in
`conntrack -L -s 198.18.0.0/24` and in the input/forward counters of
`nft list table inet honeypot_linux_sandbox`; both should show nothing but
dropped attempts.

### Suricata over the run capture (#4369)

Every Windows and Linux run (gate probes included) gets a Suricata pass over the
capture the runner already takes: the Windows guest's tap (`guest.pcap`, full
frames, now taken on every run, not only live ones) and the Linux bridge capture
filtered to the guest's MAC (`network.pcap`). CAPE's capture (`dump.pcap`) is read
once when its analysis is done.

| | Windows | Linux | CAPE |
|---|---|---|---|
| Capture read | `guest.pcap` (tcpdump on the guest tap) | `network.pcap` (tcpdump on `virbr-hpsbx`, guest MAC) | CAPE's `dump.pcap` |
| HOME_NET | `10.10.10.2` | `198.18.0.2` | `10.40.50.50` |
| Live (Threats tab) | yes, `ids/eve.json` as the `eve` feed | yes | no (CAPE has no live network feed, #4370) |
| Report | `ids` in the result (complete pass at the end) | same | same, after the analysis |
| Started by | `winsbx.Ids` before `virsh start` | `run-linux-sample.sh` after the capture starts | `cape-worker.py` (transient root unit) |

**How it attaches.** `sandbox/ids/sbx_ids.py follow` (root, on the host) streams
the growing capture file into `suricata -r /dev/stdin` running in the pinned
`ghcr.io/xore-inc/base-suricata` image (the VPS's, digest-pinned and scanned by
`base-images.yml`). The container has `--network none` (loopback only),
`--cap-drop ALL`, `no-new-privileges`, a read-only root, uid 65534, read-only
mounts of the ruleset and `sandbox/ids/suricata-sandbox.yaml`, and one writable
mount, the run's `ids/` directory. Suricata never opens an interface: there is no
af-packet socket, no IPS or inline mode, and with no interface no rule action
(reject, drop) can emit a packet. A guest that exploited a Suricata parser bug
would be in a container with nowhere to go. Nothing is added to the host's
network either (no interface, mirror, tc or nft rule), so the netgw gate's egress
evidence is unchanged; the gate's probe runs go through the runners and carry the
same Suricata pass.

**Timing.** Starting it is one process spawn in the runner (a few ms, recorded as
`ids.start_overhead_ms`). Suricata loads its rules (about 35 s for ~65k rules,
~550 MiB) while the guest boots; it reads the file, so nothing sent before it was
ready is missed, only shown later (`ids.ready_seconds`).

**End of run.** The runner stops tcpdump first, then the follower: the rest of the
file goes in, Suricata finishes, and `ids/summary.json` is the run's record:
engine and image, the ruleset release (`ids.ruleset.version`, `sha256`, rule
count, sources), mode (`live`, or `offline-after-live` when the live pass failed
and the file was read again), and every alert as Suricata wrote it, decoded app
layer included (at most 1000 records and 6 MiB; a record over 256 KiB loses its
packet and body fields, named in `_dropped`; `alerts_total` always counts all).
`SANDBOX_IDS=0` switches it off for a runner.

**Rules.** `sbx_ids.py update-rules` (daily, from `Xore-Inc/apiary-analysis:feeds/apiary-feeds-run.sh`;
the installer makes the first release) runs `suricata-update` in the same image
with the VPS's sources (ET Open, OISF TrafficID, abuse.ch SSLBL and JA3, etnetera
aggressive, tgreen hunting) plus `sandbox/ids/sandbox.rules` (our rules, SIDs
9436900-9436999: the self-test DNS and HTTP rules for
`apiary-ids-selftest.example.com` and EICAR in a stream), with
`sandbox/ids/disable.conf` (stream events only), tests the result with
`suricata -T` in the no-network container and activates it as a release named
after its UTC time and the sha256 of `suricata.rules`. Install and check:
`sudo sandbox/install-run-targets.sh` / `--check`.

## Required operating controls

- Reserve at most 4 vCPU and 8 GiB RAM per analysis VM; run one job initially.
  For scale, the Windows analysis domain is currently defined at **8 vCPU /
  16 GiB** (`sandbox/windows/packer/win11-kvm.xml`), and
  `sandbox/sandbox.env.example` ships `SANDBOX_VM_MEMORY_MB=3072` as its
  default — so this line's 4 vCPU / 8 GiB guidance matches neither figure
  exactly. It is operator guidance rather than a measured limit; settle it
  against the real per-VM reservation before relying on it.
- Enforce a 10-minute hard timeout and kill QEMU if graceful shutdown fails.
- Store golden images on root-owned storage and verify SHA-256 before every job.
- Sign/validate result JSON and treat all guest-produced text as untrusted.
- Keep packet capture on the isolated bridge; never bridge `eno*`, `ens*`, or
  `wg0` into a sandbox domain.
- Patch QEMU/libvirt regularly and stop analysis during host upgrades.
- Back up golden images separately; never back up disposable overlays.

## Linux and Windows analysis results

Each job writes a root-only directory below
`/var/lib/honeypot-sandbox/results/`. It contains the SHA-256 and file type,
exit status, stdout/stderr, timestamped `trace/strace.*` logs, process/socket snapshots,
a before/after filesystem inventory, root-only host `network.pcap`, guest
`guest-network.pcap` (including resolver traffic), and a small
`report.json`. Guest-generated
content is untrusted and must never be rendered as HTML without escaping.

PE32/PE32+ samples also receive bounded `pefile`, `objdump`, ExifTool,
Authenticode, import/export, section-entropy, imphash, ASCII, and UTF-16LE
inspection. This provides deterministic headless binary triage without the
large Java/runtime cost of automatically launching Ghidra for every capture.
With the default `SANDBOX_WINDOWS_MODE=wine`, non-DLL PE files additionally execute through
headless Wine under the same unprivileged UID, strace, 120-second guest timeout,
and disposable-VM lifecycle. Wine is behavioral emulation and may differ from
native Windows; drivers and kernel-mode payloads remain static-analysis only.

The runner classifies content rather than trusting a filename (captures are
stored by SHA-256). PE executables route to Wine, PE DLLs remain static-only,
VBS/JScript/batch/PowerShell route through their Wine interpreters, shell,
Python, PHP, and Node.js scripts route through the matching Linux interpreter,
and ELF executables run under strace: x86 natively, MIPS/ARM/PowerPC and other
architectures through the base image's `qemu-user-static` binfmt handlers
(`execution_mode` `linux-qemu-user`, #4041), still inside the same VM as the
same unprivileged UID. Archives, documents, shared
libraries, plain text, and unknown binaries receive static collection without
being blindly executed. Rebuild the golden image after adding or changing
guest interpreters:

```bash
sudo bash sandbox/prepare-linux-base.sh
```

Before submitting any real capture, validate the complete lifecycle with the
repository's harmless fixture:

```bash
sudo bash sandbox/verify-linux-sandbox.sh
```

A sample that is still running when the 120-second guest window ends (exit
124 or 137) is a complete detonation: bots never exit on their own. The
report marks it `sample_window_reached: true` and adds it to the risk score,
but `run_status` stays `completed` (#4041).

If a report says `host-timeout` or `guest-no-result`, the payload was not
successfully analyzed. Empty evidence in that report is an infrastructure
failure, not proof that the payload was inactive. The runner records the guest
serial console, QEMU log, domain state, and last host phase in the root-only
result and includes bounded diagnostics in the dashboard export. Rebuild the
base, reinstall the worker, and pass the harmless smoke test before accepting
new submissions:

```bash
sudo bash sandbox/prepare-linux-base.sh
sudo bash sandbox/repair-permissions.sh
sudo bash sandbox/install-worker.sh
sudo bash sandbox/verify-linux-sandbox.sh
```

Prepared cloud images have cloud-init and network-online waits disabled. The
sample guest uses offline injection and a fixed sandbox interface, so those
boot-time services are unnecessary and can otherwise prevent the one-shot
analysis service from starting before the host deadline.

After rebuilding the Wine-enabled base, validate Windows PE parsing, headless
Wine, both PCAPs, export, and overlay destruction with Wine's harmless Notepad
fixture:

```bash
sudo bash sandbox/verify-windows-sandbox.sh
```

### One export on its own (apiary-dashboard#727)

`GET /api/v1/run-reports/{kind}/{id}/export/{name}` is one file of the zip's
`report/` directory (`misp-event.json`, `stix-2.1.json`, ...), so the detection
flags and tags are the same in both downloads. Any signed-in reader of the run;
the dashboard's Results menu uses it for STIX 2.1 and MISP JSON.

### Download all data (zip) (#4560)

`GET /api/v1/run-reports/{kind}/{id}/zip` builds a run's whole data as one zip
in the backend; the dashboard's "Download all data (zip)" entry only hands it
on. It is an administrator's read. The archive holds the run's record
(`report/run.json`), the local-LLM summary and the Sigma rules that passed the
linter, every file the job exported (PCAPs, TLS key log, screen recording and
frames, the recorded feed and connection streams, the diagnostics bundle with
the guest's logs), and the sample. `manifest.json` and `README.txt` list every
entry with its size and SHA-256 and say what was left out and why. The sample
and everything carrying bytes the sample or its network produced (PCAPs, HTTP
bodies, streams, bundles) are AES-256 encrypted with the password `infected`;
the records, the AI output, the TLS key log and the screen images stay
readable. The archive is built in a temporary file, one at a time, and capped
at `RUN_ZIP_MAX_BYTES` (768 MiB) of input.

The archive also carries the run's reports and exports, rendered by the backend
from the stored record (`run_exports.rs`): `report/report.txt` (text report),
`report/summary.json` (JSON summary), `report/iocs.json` and `report/iocs.csv`
(hashes, public IPs, domains, URLs, mutexes, registry keys and file paths, each
with where the run saw it), `report/stix-2.1.json` (a STIX 2.1 bundle: the
malware analysis, ATT&CK techniques and one indicator per IOC) and
`report/misp-event.json` (a MISP event, `tlp:amber`, unpublished). Their ids are
UUIDv5 of the run's key and the generator version, and their times are the
run's own, so the same record always gives the same files. Only IOCs the run
observed in a malicious run are marked `to_ids`; ones the static analysis named
are labelled `static`. CI of apiary-backend validates the golden exports in
`backend-service/src/run_exports_golden/` with the OASIS STIX 2.1 validator and
MISP's event schema and type/category table ([`validate-run-exports.py`](https://github.com/Xore-Inc/apiary-backend/blob/main/scripts/validate-run-exports.py)),
and a backend test keeps those files equal to what the code renders.

## Captured-payload queue and dashboard export

After the smoke test passes, install the root-owned worker copies and systemd
path/timer units:

```bash
sudo bash sandbox/install-worker.sh
```

Queue only an existing hash-addressed Dionaea, Cowrie, or retained-script
capture. The resolver searches fixed stack-owned roots, recomputes SHA-256, and
never accepts a caller-provided filesystem path:

```bash
sudo honeypot-sandbox-submit <capture-hash-or-sha256>
```

An authenticated administrator can also select **Analyze** beside a capture on
the dashboard's `/payloads` or static-analysis page. The dashboard writes only
the validated hash into `/var/lib/honeypot-sandbox/requests/pending`; the
root-owned `honeypot-sandbox-web-requests.path` service resolves the capture and
submits it through the same deduplicating hash-only workflow. The container has
no Docker socket, libvirt, systemd, raw-result, or guest access.

Only one job runs at a time. Duplicate SHA-256 submissions are ignored. The
worker copies a payload into a root-only staging directory, uses a fresh qcow2
overlay, exports a size-bounded JSON summary, deletes the staging copy, and
retains raw guest output separately. The dashboard mounts only
`/var/lib/honeypot-sandbox/export` read-only and exposes it at `/sandbox`. Its
only write mount is the dedicated hash-request spool; it cannot access raw
traces or directly control the worker.

Both handoff and worker scripts drain their queue until it is empty. The
handoff explicitly starts the worker after a request burst, avoiding a
systemd-path race where the first job could start while later files were still
being written. Re-run `install-worker.sh` after updating these scripts; the
installer also starts both services so pre-existing queued work is resumed.

The dashboard shows worker state, queued/running/failed counts, searchable
completed reports, duration and timeout reasons, dynamic risk, static YARA
versus observed behavior, ATT&CK mappings, system calls, file changes, and
bounded packet summaries. Windows reports add PE identity, sections, imports,
categorized suspicious APIs, signature output, and extracted strings. DNS names
and bounded query/response summaries are visible. The worker copies raw host
and guest PCAPs up to 64 MiB into the read-only export directory; authenticated
administrators can download them from a result page for Wireshark/tshark.
Oversize PCAPs and complete syscall/raw-result directories remain root-only.

Every transient VM receives a fixed per-job MAC and the host-enforced
`honeypot-sandbox-strict` libvirt filter. It allows ordinary IPv4, IPv6, and ARP
analysis traffic on the isolated bridge while preventing source-MAC spoofing
and dropping other layer-2 protocols. `tcpdump` captures only that job's MAC on
`virbr-hpsbx`; a second guest-side capture includes loopback and resolver
traffic. The unprivileged sample cannot stop either root-owned capture. In
controlled mode the host endpoint exposes only DNS and the allowlisted proxy;
the bridge still has no forwarding path.

`/etc/default/honeypot-sandbox` configures raw-result (30 days) and sanitized
export (180 days) retention. `honeypot-sandbox-cleanup.timer` applies retention
daily. Failed requests remain root-only for 30 days; orphaned staged samples
expire after seven days.

The guest has 2 vCPUs and 3 GiB RAM by default. Samples execute as a locked,
unprivileged UID with `no_new_privs`, a 120-second guest timeout, and a separate
240-second host deadline. There are no shared folders, guest agent, graphical
console, clipboard, sound device, or host block devices. Every job creates a
new overlay and transient domain, then destroys and undefines both after
powered-off extraction. The default network has no NAT, no physical uplink
and no host address; its only other member is the per-job INetSim at
`198.18.0.1`, which answers DNS with its own address and serves fake HTTP/S,
SMTP, FTP and IRC. Controlled mode replaces INetSim with the restricted
services described above.

This substantially reduces risk but cannot eliminate hypervisor or kernel
escape risk. Keep QEMU/libvirt and firmware patched, never attach
`virbr-hpsbx` to a physical interface, and use a physically separate analysis
host for threats that exceed this boundary. Wine does not add a Windows image
or license to this repository and is not a substitute for a separately licensed
native-Windows malware lab.

## Run options that differ per route: interaction, UAC, elevation (#4227)

| Option | Linux sandbox | CAPE | Windows sandbox |
|---|---|---|---|
| Automated interaction | `automated`: `sandbox/guest-interact.py`, a login on a virtual console typed into through a virtual keyboard (listing folders, a note in nano, process and disk checks); a sample sees a logged-in user with a changing idle time, a growing shell history and key events | `automated` (CAPE's human module) / `off` | `automated` (in-guest orchestrator) / `off` |
| Auto-confirm UAC | not applicable | **final refusal**: UAC is off in the CAPE golden image (`EnableLUA=0`), so nothing prompts | per run (`ConsentPromptBehaviorAdmin=0`) |
| Elevate | root instead of uid 1500 | **final refusal**: samples always run elevated (High integrity, `net session` succeeds) | per run (High IL task) |

CAPE's two refusals are measured, not assumed: a benign batch file submitted through the CAPE API on 2026-12-04 (task 22) ran at the High mandatory level
(`S-1-16-12288` in `whoami /groups`), read `EnableLUA` = `0x0`, and `net session` succeeded; the result left the guest as a DNS name
(`il-high-lua-0-netsession-yes`). A per-run choice on CAPE would need UAC on in the golden image, which the agent and analysis tooling there do not support.
