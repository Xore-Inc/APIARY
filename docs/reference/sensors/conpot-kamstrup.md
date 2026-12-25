---
title: Conpot Kamstrup
description: 'Kamstrup smart-meter emulation: meter register reads and management-protocol commands.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/conpot-kamstrup/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot-kamstrup/addon.yaml) in apiary-sensors. Change that, not this page.

Kamstrup smart-meter emulation: meter register reads and management-protocol commands.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | Kamstrup_protocol, Kamstrup_management_protocol |
| Swarm stack | `sensor-conpot-kamstrup` |
| Limits | 1.0 CPU, 512M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 1025/tcp | 1025 | 1025 | Sent along by the relay |
| 50100/tcp | 50100 | 50100 | Sent along by the relay |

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

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot-kamstrup/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot-kamstrup/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/conpot/images/conpot)
