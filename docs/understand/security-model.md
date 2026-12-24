---
title: Security model
description: What APIARY protects, whom it doesn't trust, and which barriers stand in between.
---

APIARY invites attacks on purpose. Everything an attacker can touch is treated as hostile, and several independent barriers stand between it and the data. This page names the barriers and shows where each one is defined.

## Who is trusted with what

| Zone | Trusted? | May reach |
|---|---|---|
| Internet | No | The public server's open ports |
| Public server | Partly: it faces the internet, so it only relays and records traffic | The home server's sensor ports, through the tunnel |
| Sensors | No: assume they can be taken over | Their own network, plus the few host ports on a short list |
| Captured files | No | Nothing: they are stored, read, and only run inside a sandbox |
| Workers, database, backend | Yes | Each other, over internal networks |
| Dashboard | Yes, but it holds no data | The backend API |
| Signed-in people | By role: `access` to sign in, `admin` to change things | The dashboard |

```mermaid
flowchart LR
  A[Attacker] --> P[Public server]
  P -->|tunnel| S[Sensors]
  S -->|log files| W[Workers]
  W --> E[(Elasticsearch)]
  B[Backend API] --> E
  D[Dashboard] -->|signed request| B
  H[Analyst] -->|sign-in| D
  B -->|hash only| X[Sandbox]
```

**In words:** Attackers reach the sensors through the public server. Sensors hand over log files and nothing else. Workers read those files and write to the database. Analysts sign in to the dashboard, which asks the backend with a signed request. The backend sends a sandbox only the hash of a file, never the file or a command.

## Sensors are treated as taken over

- **Own network.** Each sensor stack has its own network. No sensor joins the network of the database, and none holds a database password.
- **Files, not connections.** A sensor writes log lines to a folder. The pipeline reads them from the other side.
- **Few rights.** Every sensor runs without Linux capabilities, except where a service can't work without a specific one, and with a read-only root file system. None gets the Docker socket.
- **Closed host.** A host guard drops connections from sensors to the home server and to our other machines, except for the endpoints on [one list](../../ops/firewall/hosts/homeserver-swarm-task-hosts.txt). The sensor that asks a language model for its answers reaches it only through a broker that limits the size and number of requests.
- **Web emulators run in a small VM.** Their containers start inside a virtual machine with no network card and a read-only root file system, not on the host itself. See [`ops/emulator-vm`](../../ops/emulator-vm/README.md).
- **No privileged container.** No service in the stacks runs in privileged mode.

## Captured files never run on a server

The backend sends an analyzer the SHA-256 of a file. A worker on the host finds the file by that hash and starts a fresh virtual machine from a clean image. The result comes back as files that the backend can only read.

The sandbox networks have no route out, unless the person who starts the run picks a mode that needs one. [Sandbox network modes](../sandbox/network-modes.md) explains the choices. `scripts/isolation-audit.sh` checks these barriers on the live host, and the diagnostics workflow runs it. If the script can't measure something, it reports that as a failure.

## Attackers' text stays text

User names, commands, file names and answers from a language model can all contain code.

- The dashboard shows them as plain text. A test fails if a component adds raw HTML anywhere.
- Its content security policy allows only scripts with a one-time number, plus one named analytics script.
- Text written by a language model is labelled as such. It never triggers an action by itself.

## People and services prove who they are

- **People** sign in through Keycloak with a password and a one-time code. The code is set up at the first login and is mandatory for every account (`CONFIGURE_TOTP` is a default action; the browser login requires the second factor). Passkeys are offered as well. Details: [Keycloak operations](../KEYCLOAK-OPERATIONS.md).
- **Roles decide what a person may do.** Signing in to the dashboard needs the `access` role. Changing things needs `admin`; a viewer can only read, and every write from a viewer is refused.
- **The dashboard** asks Keycloak again about once a minute (`RECHECK_INTERVAL_MS`), so a removed role or a disabled account takes effect quickly. Its requests to the backend carry the signed-in user's identity, valid for 60 seconds. The backend holds only the public key, so it can check a signature but not create one. Details: [backend trust boundary](../BACKEND-TRUST-BOUNDARY.md).
- **Machines** have their own keys with a fixed list of routes. Workers don't serve the API at all.
- **Each program that uses Elasticsearch** has its own account, over TLS. Details: [Elasticsearch security](../elasticsearch-security.md).

## Where the admin tools live

- **Keycloak's admin console, its admin API and the `master` realm** are not public. They answer only on the home server's WireGuard address; the public server's Traefik forwards the public realm only. See [Keycloak operations](../KEYCLOAK-OPERATIONS.md).
- **Admin SSH** accepts keys only. Where a host allows it, one account may also sign in with a password, and only from the home network. Root never signs in with a password. X11 and agent forwarding are off, and port forwarding is open to named accounts only. The admin service does not listen on port 22, which belongs to the decoy. Details: [SSH on our hosts](../../ops/ssh/README.md) and [signing in to the public server](../vps/SSH-ACCESS.md).

## Secrets and supply chain

- Swarm services read their secrets from files, not from the stack definition.
- CI jobs run as a system user with no sudo and no docker group. They use rootless Docker.
- CI scans the whole git history for secrets, and a second check looks for private data in the current files. The decoys contain fake passwords on purpose, so those files are on a reviewed list.
- Base images are pinned by digest. Our own images are deployed by digest too.

## Reporting

- **Found a weakness?** Please report it as described in the [security policy](../../SECURITY.md), not in a public issue.
