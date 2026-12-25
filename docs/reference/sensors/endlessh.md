---
title: Endlessh
description: 'SSH tarpit: how long a client was held on a banner that never ends.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/endlessh/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/endlessh/addon.yaml) in apiary-sensors. Change that, not this page.

SSH tarpit: how long a client was held on a banner that never ends.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | SSH |
| Swarm stack | `sensor-endlessh` |
| Limits | 1.0 CPU, 256M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 2022/tcp | 19024 | 2222 | Sent along by the relay |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Event | `event` |
| Held for | `held_ms` |
| Banner lines | `lines` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Clients trapped | `event` is `connect` |
| Clients released | `event` is `disconnect` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/endlessh/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/endlessh/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/endlessh/images/endlessh-honeypot)
