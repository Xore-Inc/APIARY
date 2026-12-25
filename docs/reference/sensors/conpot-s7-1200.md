---
title: Conpot S7-1200
description: 'Siemens S7-1200 PLC emulation: S7comm and Modbus against a small controller.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/conpot-s7-1200/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot-s7-1200/addon.yaml) in apiary-sensors. Change that, not this page.

Siemens S7-1200 PLC emulation: S7comm and Modbus against a small controller.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | Modbus, S7comm |
| Swarm stack | `sensor-conpot-s7-1200` |
| Limits | 1.5 CPU, 768M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 1102/tcp | 1102 | 102 | Sent along by the relay |
| 1502/tcp | 1502 | 502 | Sent along by the relay |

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

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot-s7-1200/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot-s7-1200/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot/images/conpot)
