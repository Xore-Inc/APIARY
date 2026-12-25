---
title: Conpot
description: 'Industrial control protocol: the request an attacker sent and the response the emulated device served.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/conpot/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot/addon.yaml) in apiary-sensors. Change that, not this page.

Industrial control protocol: the request an attacker sent and the response the emulated device served.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | SNMP, Modbus, S7comm, ENIP, Bacnet, IPMI |
| Swarm stack | `sensor-conpot` |
| Limits | 2.0 CPU, 1G memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 102/tcp | 102 | 102 | Sent along by the relay |
| 502/tcp | 502 | 502 | Sent along by the relay |
| 44818/tcp | 44818 | 44818 | Sent along by the relay |
| 161/udp | 19161 | 161 | Added later from the relay's log |
| 47808/udp | 47808 | 47808 | Added later from the relay's log |
| 623/udp | 623 | 623 | Added later from the relay's log |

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

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot/images/conpot)
