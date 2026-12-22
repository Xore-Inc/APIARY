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
| Signed-in people | By role: viewer or admin | The dashboard |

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

## Captured files never run on a server

The backend sends an analyzer the SHA-256 of a file. A worker on the host finds the file by that hash and starts a fresh virtual machine from a clean image. The result comes back as files that the backend can only read.

The sandbox networks have no route out, unless the person who starts the run picks a mode that needs one. [Sandbox network modes](../sandbox/network-modes.md) explains the choices. `scripts/isolation-audit.sh` checks these barriers on the live host, and the diagnostics workflow runs it. If the script can't measure something, it reports that as a failure.

## Attackers' text stays text

User names, commands, file names and answers from a language model can all contain code.

- The dashboard shows them as plain text. A test fails if a component adds raw HTML anywhere.
- Its content security policy allows only scripts with a one-time number, plus one named analytics script.
- Text written by a language model is labelled as such. It never triggers an action by itself.

## People and services prove who they are

- **People** sign in through Keycloak. The dashboard asks Keycloak again about once a minute, so a removed role or a disabled account takes effect quickly.
- **The dashboard** signs every request to the backend for one user, one route and one minute. The backend holds only the public key, so it can check a signature but not create one. Details: [backend trust boundary](../BACKEND-TRUST-BOUNDARY.md).
- **Machines** have their own keys with a fixed list of routes. Workers don't serve the API at all.
- **Each program that uses Elasticsearch** has its own account, over TLS. Details: [Elasticsearch security](../elasticsearch-security.md).

## Secrets and supply chain

- Swarm services read their secrets from files, not from the stack definition.
- CI scans the whole git history for secrets, and a second check looks for private data in the current files. The decoys contain fake passwords on purpose, so those files are on a reviewed list.
- Base images are pinned by digest. Our own images are deployed by digest too.

## Limits

- **A honeypot can be recognised.** We work on making that harder, but don't count on it.
- **Sensors can be taken over.** The design limits what an attacker gains from that. It doesn't rule it out.
- **Found a weakness?** Please report it as described in the [security policy](../../SECURITY.md), not in a public issue.
