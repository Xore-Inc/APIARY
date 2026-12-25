---
title: DNP3
description: 'DNP3: the function codes requested against the emulated outstation.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/dnp3/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dnp3/addon.yaml) in apiary-sensors. Change that, not this page.

DNP3: the function codes requested against the emulated outstation.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | DNP3 |
| Swarm stack | `sensor-dnp3` |
| Limits | 1.0 CPU, 256M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 20000/tcp | 20000 | 20000 | Sent along by the relay |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Event | `event` |
| Function | `function` |
| Application function | `app_function` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Frames | `event` is `frame` |
| Malformed frames | `event` is `malformed_frame` |
| Operate commands | `app_function` contains `operate` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dnp3/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dnp3/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dnp3/images/dnp3-honeypot)
