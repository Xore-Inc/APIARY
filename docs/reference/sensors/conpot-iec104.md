---
title: Conpot IEC104
description: 'IEC 60870-5-104 substation emulation: telecontrol start/stop and interrogation commands.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/conpot-iec104/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot-iec104/addon.yaml) in apiary-sensors. Change that, not this page.

IEC 60870-5-104 substation emulation: telecontrol start/stop and interrogation commands.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | Iec104 |
| Swarm stack | `sensor-conpot-iec104` |
| Limits | 1.0 CPU, 512M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 2404/tcp | 2404 | 2404 | Sent along by the relay |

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

## Protection

- Its file system can't be changed.
- It has no Linux capabilities, except `NET_BIND_SERVICE`.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot-iec104/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot-iec104/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot/images/conpot)
