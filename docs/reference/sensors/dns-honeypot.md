---
title: DNS honeypot
description: 'DNS: the names queried and the record types asked for.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/dns-honeypot/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dns-honeypot/addon.yaml) in apiary-sensors. Change that, not this page.

DNS: the names queried and the record types asked for.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | DNS |
| Swarm stack | `sensor-dns-honeypot` |
| Limits | 1.0 CPU, 256M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 53/udp | 19053 | 53 | Added later from the relay's log |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Query | `query` |
| Type | `qtype` |
| Transport | `proto` |
| Recursion | `rd` |
| EDNS profiles | `edns_profile` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Queries | `event` is `query` |
| ANY queries (amplification) | `qtype` is `255` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dns-honeypot/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dns-honeypot/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dns-honeypot/images/dns-honeypot)
