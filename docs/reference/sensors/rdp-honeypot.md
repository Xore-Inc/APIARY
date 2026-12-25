---
title: RDP honeypot
description: 'RDP: the first connection request, with the name the client claimed in its mstshash cookie (if any) and the security protocols it asked for; the sensor closes before any authentication.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/rdp-honeypot/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/rdp-honeypot/addon.yaml) in apiary-sensors. Change that, not this page.

RDP: the first connection request, with the name the client claimed in its mstshash cookie (if any) and the security protocols it asked for; the sensor closes before any authentication.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | RDP |
| Swarm stack | `sensor-rdp` |
| Limits | 1.0 CPU, 256M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 3389/tcp | 3389 | 3389 | Sent along by the relay |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Event | `event` |
| Claimed name (mstshash cookie) | `canonical_user` or `username` |
| Requested protocols | `requested_protocols` |
| Names claimed in the cookie | `username` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| RDP connections | `event` is `connect` |
| Cookies with a name | Events with a value in `username` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/rdp-honeypot/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/rdp-honeypot/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/rdp-honeypot/images/rdp-honeypot)
