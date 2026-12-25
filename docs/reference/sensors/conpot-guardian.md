---
title: Conpot Guardian
description: 'Guardian AST tank-gauge emulation: the fuel inventory commands a scanner sends.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/conpot-guardian/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot-guardian/addon.yaml) in apiary-sensors. Change that, not this page.

Guardian AST tank-gauge emulation: the fuel inventory commands a scanner sends.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | Guardian_ast |
| Swarm stack | `sensor-conpot-guardian` |
| Limits | 1.0 CPU, 512M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 10001/tcp | 10001 | 10001 | Sent along by the relay |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Protocol | `protocol` |
| Event | `event_type` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Connections | `event_type` is `NEW_CONNECTION` |
| Requests answered | Events with a value in `request` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities, except `NET_BIND_SERVICE`.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot-guardian/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot-guardian/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot/images/conpot)
