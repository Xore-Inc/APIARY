# Modules: the other APIARY repositories

APIARY runs the platform. The parts that change on their own live in their own repositories,
each with its code, images, stack files, tests and issues:

| Repository | Contents |
|---|---|
| [apiary-build](https://github.com/Xore-Inc/apiary-build) | shared CI and the base images |
| [apiary-sensors](https://github.com/Xore-Inc/apiary-sensors) | the sensors, one folder per add-on |
| [apiary-analysis](https://github.com/Xore-Inc/apiary-analysis) | Ghidra, YARA, LLM and ML workers |
| [apiary-backend](https://github.com/Xore-Inc/apiary-backend) | backend API and workers |
| [apiary-sandbox](https://github.com/Xore-Inc/apiary-sandbox) | malware sandboxes |

A change to a module needs a pull request there and one deploy of the stack. APIARY is involved only when
the module needs something new from the platform: a port, a subnet, a Filebeat entry or a sensor
in the catalog.

## What APIARY pins

Every module generates a `platform.json`. `modules/<repo>.json` is a copy of it, and
`modules/lock.json` holds the commit it came from and its hash. From the pinned files
`scripts/apiary_modules.py` writes:

- the two port lists of the homeserver guard: ports the VPS may reach, and the module's
  `loopback_only` ports, which only the host itself may,
- portbridge's `RULES` and the public ports of the VPS firewall,
- two marked regions of `filebeat.yml`, with a new config version when they change,
- `modules/sensor-catalog.json`, the sensor catalog; apiary-backend pins a copy of it,
- the commit whose personas and snare page `honeypot-init` uses,
- the generated sensor and stack pages of the documentation (`site/scripts/reference.py`,
  run by `update`).

Don't edit these by hand. A port that belongs to a stack in this repository goes outside the
marked regions, as before.

```sh
scripts/apiary_modules.py update apiary-sensors    # pin the newest main, then render
scripts/apiary_modules.py check                    # what CI runs
```

`check` refuses an edited copy, a commit that is not on the module's main or does not hold
the file, and any port, subnet or
stack name that two repositories use. `modules/nodes.json` says which hosts a placement label
means, because the same port is fine on two hosts. A label it does not know counts as "could be
any host".

After the merge, deploy only what changed: the guard list, portbridge, the VPS firewall or
Filebeat. A change of digests alone needs no new pin.

`honeypot-init` reads the personas from `/opt/stacks/apiary-sensors` on the homeserver.
`step_module_checkout` of `scripts/install-homeserver.sh` makes that checkout, as root, and
nothing else writes there. `persona-apply` refuses to start when it is not at the pinned commit,
so after a new pin make the checkout again before you deploy `honeypot-init`.

## Newest or approved

An installation takes its stacks in one of two ways (#5399). Everything else that is pinned
(ports, guards, host files, personas) comes from the pinned commit in both.

| | The sync follows | A module changes | Updated by |
|---|---|---|---|
| **newest** | `main` of the module | the next `deploy` takes it | `stackctl deploy <stack>` |
| **approved** | the mark of the commit in `modules/lock.json` | nothing happens here | a newer APIARY release, then `stackctl ensure` and `deploy` |

`stackctl ensure` keeps what a stack's sync follows already, and gives a new stack what the
other syncs follow. Where there are none yet, the installation is new and gets the approved
versions, so that the same APIARY release installs the same stacks a week later. `--follow
newest` or `--follow approved` says it explicitly. Stacks of this repository follow the same
rule: `main`, or the mark of the commit that is checked out.

A mark is a branch `approved/<full commit>`, because Arcane can follow nothing but a branch. It
carries the commit in its name and never moves; `stackctl` refuses one that points anywhere else,
before it changes anything.

```sh
scripts/apiary_modules.py marks           # which ones this checkout needs and which are missing
scripts/apiary_modules.py marks --push    # one step of a release, from the released commit
```

**Marks are set only as one step of a release**: one per repository and release, never for each
new pin or approved commit. A new installation therefore starts from a released commit; from any
other one, `stackctl ensure` stops and says that the mark is missing. A mark stays as long as an
installation may follow it. Whoever or whatever cleans up branches leaves `approved/**` out;
nothing in this repository or in apiary-build deletes them today. The ruleset that forbids moving
and deleting them is a setting of each repository and is made with the first release that has marks.

`stackctl status <stack>` shows the version that runs beside the approved and the newest one,
and says whether its stack files are the same, older or newer.

## A change to Filebeat or the ingest pipelines

CI runs the golden test of the pinned apiary-sensors with this repository's `filebeat.yml`,
Filebeat image and `elasticsearch-setup.sh`. When a change alters the documents on purpose:

1. In apiary-sensors, run `tools/contracts.py pin <head commit of the pull request here>` and
   `tools/golden/test_golden.sh --update`, review the difference and merge it.
2. Here, run `scripts/apiary_modules.py update apiary-sensors`.

## Additional add-on sources

An installation can also run sensor add-ons that are in none of the module repositories. Such
a source has the layout of apiary-sensors, with its generated `platform.json` and stack
files. Nothing of it is pinned or written here, and without one nothing changes.

    scripts/additional_addons.py on     NAME --source DIR
    scripts/additional_addons.py off    NAME
    scripts/additional_addons.py remove NAME
    scripts/additional_addons.py status NAME

`on` also updates. It adds the add-on's port to the homeserver's two guards first, then
deploys it as the stack `add-NAME`, stores its catalogue row and, unless `--no-public` is
given, puts a forwarder of its own on the edge and opens the public port once that forwarder
holds it. `off` closes the public port and stops the stack; `remove` also takes the stacks and
port rows away. Both work without the source: `/etc/apiary/additional-host-ports.txt` on the
homeserver lists each add-on's ports and the public ones it opened. Events, logs, volumes and
the catalogue row stay. `--dry-run` prints what would run.

Reserved for these add-ons, so that no public add-on takes them: host ports 19700 to 19749,
subnets 10.200.200.0/24 to 10.200.249.0/24, and log folders `add-<name>`. The guards take no
other port from the list. A public port needs a sensor that takes a PROXY header, and cannot be
one the platform or the edge host uses.

The stack file is checked before anything changes. It may use images at `ghcr.io/xore-inc`
named by digest, the ports and subnets in `platform.json`, its own log folder, the marker folder,
external volumes named `NAME-...` and tmpfs. Every service is read-only, drops all capabilities,
names the user it runs as (not root), logs with `local` or `json-file`, has limits and is placed
on the sensor node. Secrets, configs, foreign networks, names of the platform's own sensors and
the names it gives its own records are refused. A public port has the protocol of its host port. Images are pulled with the manager's own registry
login, and what runs inside them is not checked: only use a source you trust. Whatever name a
record gives itself, it is stored as a record of the add-on whose folder it came from.

Viewers are not shown what visitors typed. This works by field name: an add-on writes a password
as `password` and any other text a visitor wrote as `content`, and names no such value in a
column under another name.

The platform needs the guards from `ops/firewall/install-host-guards.sh homeserver`, the
current `elk` stack and the accounts from `scripts/es-security-provision.py` before the first
add-on; the command checks all three.

## Moving a stack

1. The module has the stack file with the same spec, and its `platform.json` is pinned here.
2. `ops/swarm/stackctl.py ensure <stack> --repository apiary-sensors` points the sync there.
   Nothing is deployed yet.
3. `ops/swarm/stackctl.py deploy <stack>`. With an unchanged spec no task restarts.
4. After one real update and one rollback from the new repository, the old files are deleted here.

While a stack is in both repositories, `stackctl` leaves its sync where it is, and `check`
compares the ports and subnets of the two copies. `stackctl` reads module repositories through a
bare clone in `~/.cache/apiary/repos`.
