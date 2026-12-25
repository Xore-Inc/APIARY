---
title: Elasticpot
description: 'Elasticsearch emulation: the queries and URLs attackers sent.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/elasticpot/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/elasticpot/addon.yaml) in apiary-sensors. Change that, not this page.

Elasticsearch emulation: the queries and URLs attackers sent.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | HTTP |
| Swarm stack | `sensor-elasticpot` |
| Limits | 1.0 CPU, 512M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 9201/tcp | 9201 | 9200 | Added later from the relay's log |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Url | `url` |
| Event | `eventid` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Recon requests | `eventid` is `elasticpot.recon` |
| Attacks | `eventid` is `elasticpot.attack` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- Programs in it can't gain more rights.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/elasticpot/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/elasticpot/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/elasticpot/images/elasticpot)
