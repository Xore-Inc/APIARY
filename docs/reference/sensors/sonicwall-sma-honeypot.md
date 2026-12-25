---
title: SonicWall SMA
description: HTTP requests against an emulated SonicWall SMA1000 appliance and its management console relay.
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/sonicwall-sma-honeypot/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/sonicwall-sma-honeypot/addon.yaml) in apiary-sensors. Change that, not this page.

HTTP requests against an emulated SonicWall SMA1000 appliance and its management console relay.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | HTTPS |
| Swarm stack | `sensor-sonicwall-sma` |
| Limits | 1.0 CPU, 256M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 8543/tcp | 8543 | 8443 | Sent along by the relay |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Request | `path` |
| Event | `event` |
| User agent | `user_agent` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Requests | Events with a value in `path` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/sonicwall-sma-honeypot/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/sonicwall-sma-honeypot/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/sonicwall-sma-honeypot/images/sonicwall-sma-honeypot)
