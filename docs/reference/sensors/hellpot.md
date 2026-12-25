---
title: HellPot
description: 'Tarpit: how long a crawler stayed and how many bytes it swallowed.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/hellpot/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/hellpot/addon.yaml) in apiary-sensors. Change that, not this page.

Tarpit: how long a crawler stayed and how many bytes it swallowed.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | HTTP |
| Swarm stack | `sensor-hellpot` |
| Limits | 1.0 CPU, 512M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 8080/tcp | 8080 | 8080 | Added later from the relay's log |
| No port of its own | 8090 | 8090 | Doesn't apply |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Request | `path` or `URL` |
| Bytes sent | `BYTES` |
| Held for | `DURATION` |
| User agent | `user_agent` or `USERAGENT` |
| Paths | `path` |
| User agents | `user_agent` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Crawlers trapped | `message` is `NEW` |
| Sessions ended | Events with a value in `BYTES` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/hellpot/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/hellpot/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/hellpot/images/hellpot)
